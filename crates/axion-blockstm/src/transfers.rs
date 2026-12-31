//! A transfer can run against the immutable parent if it owns both endpoints.
//! Use the normal VM and verify every observed access before combining results.
//! Until the entire road qualifies nothing is published to shared memory.
use super::*;
use axion_engine::AccountChange;
use std::collections::{BTreeMap, HashSet};

struct Payments {
    accounts: Vec<(Address, AccountInfo)>,
    fees: U256,
    outcomes: Vec<Outcome>,
}

fn disjoint(txs: &[DecodedTx], coinbase: Address, natives: &dyn Natives) -> bool {
    let mut endpoints = HashSet::with_capacity(txs.len() * 2);
    txs.iter().all(|tx| {
        let Some(to) = tx.to().map(Address::from) else {
            return false;
        };
        let from = Address::from(tx.sender);
        tx.tx_type() <= 2
            && tx.input().is_empty()
            && tx.access_list().is_none_or(|list| list.is_empty())
            && from != coinbase
            && to != coinbase
            && from != axion_evm_tx::PQ_REGISTRY
            && to != axion_evm_tx::PQ_REGISTRY
            // Exclude the reserved precompile range and network natives.
            && to.as_slice()[..18] != [0; 18]
            && !natives.addresses().contains(&to)
            && endpoints.insert(from)
            && endpoints.insert(to)
    })
}

impl Block<'_> {
    fn payments(
        &self,
        start: usize,
        part: &[DecodedTx],
        state: &dyn PreState,
    ) -> Result<Option<Payments>, EngineError> {
        let mut evm = self.evm();
        let mut accounts = Vec::with_capacity(2 * part.len());
        let mut outcomes = Vec::with_capacity(part.len());
        let mut fees = U256::ZERO;
        for (offset, tx) in part.iter().enumerate() {
            let from = Address::from(tx.sender);
            let to = Address::from(tx.to().expect("checked payment"));
            // Empty calldata can invoke code. This speculative probe may
            // precede nonce validation, so defer an unavailable target to STM.
            match state.account_without_code(to) {
                Ok(None) => {}
                Ok(Some(i))
                    if i.code_hash == KECCAK_EMPTY
                        && i.code.as_ref().is_none_or(Bytecode::is_empty) => {}
                _ => return Ok(None),
            }
            let (run, writes) = match self.execute(&mut evm, start + offset) {
                Ok(result) => result,
                Err(Stop::Fatal(e)) => return Err(e),
                Err(Stop::Sequential | Stop::Blocked(_)) => return Ok(None),
            };
            if !matches!(run.outcome, Outcome::Executed(ref r) if r.is_success())
                || !run.reads.iter().all(|read| match read {
                    Read::Account { address, seen, .. } => {
                        (*address == from || *address == to)
                            && seen.is_none_or(|(_, _, hash)| hash == KECCAK_EMPTY)
                    }
                    // No transaction in the accepted set writes storage.
                    Read::RegistryUnwritten => true,
                    _ => false,
                })
            {
                return Ok(None);
            }
            evm.ctx.journaled_state.db_mut().reads = run.reads;
            for (location, entry) in writes {
                match (location, entry) {
                    (Location::Account(a), Entry::Account(Some(info)))
                        if (a == from || a == to) && info.code_hash == KECCAK_EMPTY =>
                    {
                        accounts.push((a, info));
                    }
                    (Location::Account(a), Entry::Credit(amount)) if a == self.env.coinbase => {
                        let Some(sum) = fees.checked_add(amount) else {
                            return Ok(None);
                        };
                        fees = sum;
                    }
                    _ => return Ok(None),
                }
            }
            outcomes.push(run.outcome);
        }
        Ok(Some(Payments {
            accounts,
            fees,
            outcomes,
        }))
    }
}

impl BlockStm {
    pub(super) fn independent_transfers(
        &self,
        env: &Env,
        txs: &[DecodedTx],
        state: &dyn PreState,
        natives: &dyn Natives,
    ) -> Result<Option<EngineOutput>, EngineError> {
        if !disjoint(txs, env.coinbase, natives) {
            return Ok(None);
        }
        let block = Block::new(Interpreter::Revm, env, txs, state, natives, 0)?;
        let width = txs.len().div_ceil(self.workers.get()).max(32);
        // Keep a declined chunk distinct from an actual execution error.
        let chunks: Vec<_> = txs
            .par_chunks(width)
            .enumerate()
            .map(|(i, part)| block.payments(i * width, part, state))
            .collect::<Result<_, _>>()?;
        // Apply the shared block gas constraint in transaction order.
        let mut remaining = env.gas_limit;
        let mut fees = U256::ZERO;
        let mut outcomes = Vec::with_capacity(txs.len());
        let mut changes = BTreeMap::<Address, AccountChange>::new();
        for chunk in chunks {
            let Some(chunk) = chunk else { return Ok(None) };
            for outcome in chunk.outcomes {
                let Outcome::Executed(ref result) = outcome else {
                    return Ok(None);
                };
                if txs[outcomes.len()].gas_limit() > remaining {
                    return Ok(None);
                }
                remaining = remaining.saturating_sub(result.tx_gas_used());
                outcomes.push(outcome);
            }
            let Some(sum) = fees.checked_add(chunk.fees) else {
                return Ok(None);
            };
            fees = sum;
            // Every account has a single final writer and no storage.
            for (address, info) in chunk.accounts {
                changes.insert(
                    address,
                    AccountChange {
                        info: Some(info),
                        ..Default::default()
                    },
                );
            }
        }
        // The coinbase cannot be read. All its credits are nonnegative
        // and can be added once with the ordinary overflow checks.
        if !fees.is_zero() {
            let mut info = state
                .account_without_code(env.coinbase)
                .map_err(EngineError::State)?
                .unwrap_or_default();
            info.balance = info
                .balance
                .checked_add(fees)
                .ok_or(EngineError::BalanceOverflow)?;
            if info.code.is_none() && info.code_hash != KECCAK_EMPTY {
                info.code = Some(
                    state
                        .code_by_hash(info.code_hash)
                        .map_err(EngineError::State)?,
                );
            }
            changes.insert(
                env.coinbase,
                AccountChange {
                    info: Some(info),
                    ..Default::default()
                },
            );
        }
        Ok(Some(EngineOutput { outcomes, changes }))
    }
}
