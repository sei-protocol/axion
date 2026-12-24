//! Block-STM transactions run on `evm2`.

use std::cell::{Cell, RefCell};

use alloy_primitives::{Address, B256, U256};
use axion_engine::{
    check_balances_conserved,
    evm2::{convert_result, deferred_fee_evm, map_handler_error, transact},
    EngineError, Env, Outcome, Refusal, HISTORY_STORAGE_ADDRESS,
};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountChanges, AccountInfo, Database},
    interpreter::Word,
    registry::HandlerError,
    BaseEvmTypes, Evm,
};
use revm::{
    context::result::{ExecutionResult, HaltReason},
    state::{AccountInfo as RevmAccountInfo, Bytecode as RevmBytecode},
};

use crate::{
    memory::{seen, Entry, Location, Memory, Read},
    Block, MemoryError, Run, Stop, Worker,
};

/// Calls `f` with an `evm2` worker for `block`.
pub(crate) fn with_worker<R>(block: &Block<'_>, f: impl FnOnce(&mut dyn Worker) -> R) -> R {
    let view = View::default();
    let balance_overflow = Cell::new(false);
    let registry_tx = Cell::new(false);
    let db = MemoryDb {
        memory: &block.memory,
        env: block.env,
        view: &view,
    };
    let mut worker = Evm2Worker {
        evm: deferred_fee_evm(
            block.env,
            db,
            block.natives,
            &balance_overflow,
            &registry_tx,
        ),
        view: &view,
        balance_overflow: &balance_overflow,
        registry_tx: &registry_tx,
    };
    f(&mut worker)
}

/// The transaction a worker runs, and what it has read so far.
#[derive(Default)]
struct View {
    tx: Cell<usize>,
    reads: RefCell<Vec<Read>>,
}

struct Evm2Worker<'a> {
    evm: Evm<'a, BaseEvmTypes>,
    view: &'a View,
    balance_overflow: &'a Cell<bool>,
    registry_tx: &'a Cell<bool>,
}

impl Worker for Evm2Worker<'_> {
    fn execute(
        &mut self,
        block: &Block<'_>,
        tx: usize,
    ) -> Result<(Run, Vec<(Location, Entry)>), Stop> {
        let decoded = &block.txs[tx];
        if decoded.gas_limit() > block.env.gas_limit {
            return Ok((Run::rejected(Refusal::GasLimitReached), Vec::new()));
        }
        self.view.tx.set(tx);
        self.view.reads.borrow_mut().clear();
        let live = block.check_live_authorization(tx, &mut self.view.reads.borrow_mut())?;
        if let Err(reason) = live {
            let reads = self.view.reads.take();
            return Ok((
                Run {
                    outcome: Outcome::Rejected(Refusal::Unauthorized(reason)),
                    reads,
                },
                Vec::new(),
            ));
        }
        self.balance_overflow.set(false);
        self.registry_tx.set(decoded.is_registry());
        // Reads cached for another transaction may be stale for this one.
        // Code is keyed by its hash, so it stays.
        let cache = &mut self.evm.overlay_db_mut().cache;
        cache.accounts.clear();
        cache.storage.clear();
        cache.block_hashes.clear();
        let executed = transact(&mut self.evm, decoded);
        let reads = self.view.reads.take();
        if self.balance_overflow.get() {
            // A speculative read can observe a double-counted balance; let
            // the sequential engine confirm whether it is real.
            return Err(Stop::Sequential);
        }
        let executed = match executed {
            Ok(executed) => executed,
            Err(error) => {
                if let HandlerError::Database(error) = &error {
                    match error.downcast_ref::<MemoryError>() {
                        Some(MemoryError::Blocked(blocking)) => {
                            return Err(Stop::Blocked(*blocking))
                        }
                        Some(MemoryError::BalanceOverflow) => return Err(Stop::Sequential),
                        _ => {}
                    }
                }
                return match map_handler_error(error) {
                    Ok(refusal) => Ok((
                        Run {
                            outcome: Outcome::Rejected(refusal),
                            reads,
                        },
                        Vec::new(),
                    )),
                    Err(EngineError::BalanceOverflow) => Err(Stop::Sequential),
                    Err(error) => Err(Stop::Fatal(error)),
                };
            }
        };
        let fee = block.env.fee(decoded, executed.result().tx_gas_used());
        if check_balances_conserved(
            executed.account_changes().map(|account| {
                (
                    account.original.map_or(U256::ZERO, |info| info.balance),
                    account.current.map_or(U256::ZERO, |info| info.balance),
                )
            }),
            fee,
        )
        .is_err()
        {
            return Err(Stop::Sequential);
        }
        let writes = writes(&block.memory, block.env, executed.account_changes(), fee)?;
        let result =
            convert_result(executed.discard(), decoded.to().is_none()).map_err(Stop::Fatal)?;
        if matches!(
            result,
            ExecutionResult::Halt {
                reason: HaltReason::OverflowPayment,
                ..
            }
        ) {
            return Err(Stop::Sequential);
        }
        let run = Run {
            outcome: Outcome::Executed(result),
            reads,
        };
        Ok((run, writes))
    }
}

/// The writes of one transaction, with its `fee` credited to the coinbase.
fn writes<'c>(
    memory: &Memory<'_>,
    env: &Env,
    accounts: impl Iterator<Item = AccountChanges<'c>>,
    fee: U256,
) -> Result<Vec<(Location, Entry)>, Stop> {
    let coinbase = env.coinbase;
    let mut writes = Vec::new();
    let mut credited = fee.is_zero();
    for account in accounts {
        if !account.touched && !account.is_changed() {
            continue;
        }
        let address = account.address;
        if account.selfdestructed {
            if address == coinbase && !credited {
                // The sequential engine pays the tip into the destroyed
                // account before it is cleared; let it decide.
                return Err(Stop::Sequential);
            }
            // EIP-8246 keeps the balance a destroyed account still holds.
            let info = revm_info(account.current).filter(|info| !info.is_empty());
            writes.push((Location::Account(address), Entry::Account(info)));
            writes.push((Location::Reset(address), Entry::Reset));
            continue;
        }
        let created = account.created || account.storage.wiped;
        if created {
            writes.push((Location::Reset(address), Entry::Reset));
        }
        let original = revm_info(account.original);
        let mut info = revm_info(account.current).unwrap_or_else(|| RevmAccountInfo {
            code: None,
            ..Default::default()
        });
        if address == coinbase {
            info.balance = info.balance.checked_add(fee).ok_or(Stop::Sequential)?;
            credited = true;
        }
        if let Some((hash, code)) = account.code {
            let code = RevmBytecode::new_raw(code.original_bytes());
            memory.add_code(hash, code.clone());
            info.code = Some(code);
        }
        if created
            || address == coinbase
            || seen(&Some(info.clone())) != seen(&Some(original.unwrap_or_default()))
        {
            let info = (!info.is_empty()).then_some(info);
            writes.push((Location::Account(address), Entry::Account(info)));
        }
        if created {
            for (slot, value) in &account.storage.slots {
                writes.push((
                    Location::Slot(address, *slot),
                    Entry::Slot(value.value.current),
                ));
            }
        } else {
            for (slot, value) in account.storage.changed_slots() {
                writes.push((Location::Slot(address, *slot), Entry::Slot(value.current)));
            }
        }
    }
    if !credited {
        writes.push((Location::Account(coinbase), Entry::Credit(fee)));
    }
    Ok(writes)
}

fn revm_info(info: Option<&AccountInfo>) -> Option<RevmAccountInfo> {
    info.map(|info| RevmAccountInfo {
        balance: info.balance,
        nonce: info.nonce,
        code_hash: info.code_hash,
        code: None,
        account_id: None,
    })
}

/// The view of one transaction: memory below its index, plus its reads.
struct MemoryDb<'a> {
    memory: &'a Memory<'a>,
    env: &'a Env,
    view: &'a View,
}

impl Database for MemoryDb<'_> {
    type Error = MemoryError;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, MemoryError> {
        let (info, from_pre) = self.memory.account(*address, self.view.tx.get())?;
        self.view.reads.borrow_mut().push(Read::Account {
            address: *address,
            seen: seen(&info),
            from_pre,
        });
        Ok(info.map(|info| AccountInfo::new(info.balance, info.nonce, info.code_hash, None)))
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, MemoryError> {
        let code = self
            .memory
            .code_by_hash(*code_hash)
            .map_err(MemoryError::State)?;
        Ok(Bytecode::new_raw(code.original_bytes()))
    }

    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, MemoryError> {
        let (value, from_pre) = self.memory.storage(*address, *key, self.view.tx.get())?;
        self.view.reads.borrow_mut().push(Read::Slot {
            address: *address,
            slot: *key,
            value,
            from_pre,
        });
        Ok(value)
    }

    fn get_block_hash(&mut self, number: &Word) -> Result<B256, MemoryError> {
        let env = self.env;
        env.block_hash(number.to::<u64>(), |slot| {
            self.get_storage(&HISTORY_STORAGE_ADDRESS, &slot)
        })
    }
}
