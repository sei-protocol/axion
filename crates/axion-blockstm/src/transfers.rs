//! Each sender spends once. A recipient may receive many credits but never spend.
//! Use the normal VM and verify every observed access before combining results.
//! Until the entire road qualifies nothing is published to shared memory.
use super::*;
use axion_engine::AccountChange;
use std::collections::{btree_map, BTreeMap, HashSet};

struct Payment {
    sender: AccountInfo,
    recipient: Option<AccountInfo>,
    outcome: Outcome,
}

struct Payments {
    payments: Vec<Payment>,
    fees: U256,
}

fn independent_senders(txs: &[DecodedTx], coinbase: Address, natives: &dyn Natives) -> bool {
    let mut senders = HashSet::with_capacity(txs.len());
    // Collect all senders first so a later spend also disqualifies a payee.
    if !txs.iter().all(|tx| senders.insert(tx.sender)) {
        return false;
    }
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
            && !senders.contains(&to.into_array())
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
        let mut payments = Vec::with_capacity(part.len());
        let mut fees = U256::ZERO;
        let mut writes = Vec::new();
        for (offset, tx) in part.iter().enumerate() {
            let from = Address::from(tx.sender);
            let to = Address::from(tx.to().expect("checked payment"));
            // Empty calldata can invoke code. This speculative probe may
            // precede nonce validation, so defer an unavailable target to STM.
            // Let the VM and subsequent credits reuse this parent lookup.
            // MemoryDb still checks versions and records the actual VM read.
            let cached = &mut evm.ctx.journaled_state.db_mut().cached_parent;
            if cached.as_ref().is_none_or(|(address, _)| *address != to) {
                let Ok(info) = state.account_without_code(to) else {
                    return Ok(None);
                };
                *cached = Some((to, info));
            }
            let (balance, nonce) = match &cached.as_ref().expect("loaded payee").1 {
                None => (U256::ZERO, 0),
                Some(i)
                    if i.code_hash == KECCAK_EMPTY
                        && i.code.as_ref().is_none_or(Bytecode::is_empty) =>
                {
                    (i.balance, i.nonce)
                }
                _ => return Ok(None),
            };
            let run = match self.execute_into(&mut evm, start + offset, &mut writes) {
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
            let mut sender = None;
            let mut recipient = None;
            for (location, entry) in writes.drain(..) {
                match (location, entry) {
                    (Location::Account(a), Entry::Account(Some(info)))
                        if a == from && info.code_hash == KECCAK_EMPTY =>
                    {
                        sender = Some(info);
                    }
                    (Location::Account(a), Entry::Account(Some(info)))
                        if a == to
                            && info.code_hash == KECCAK_EMPTY
                            && info.nonce == nonce
                            && !tx.value().is_zero()
                            && balance.checked_add(tx.value()) == Some(info.balance) =>
                    {
                        recipient = Some(info);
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
            let Some(sender) = sender else {
                return Ok(None);
            };
            if recipient.is_none() && !tx.value().is_zero() {
                return Ok(None);
            }
            payments.push(Payment {
                sender,
                recipient,
                outcome: run.outcome,
            });
        }
        Ok(Some(Payments { payments, fees }))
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
        if !independent_senders(txs, env.coinbase, natives) {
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
            for Payment {
                sender,
                recipient,
                outcome,
            } in chunk.payments
            {
                let Outcome::Executed(ref result) = outcome else {
                    return Ok(None);
                };
                let tx = &txs[outcomes.len()];
                if tx.gas_limit() > remaining {
                    return Ok(None);
                }
                remaining = remaining.saturating_sub(result.tx_gas_used());
                outcomes.push(outcome);
                changes.entry(Address::from(tx.sender)).or_default().info = Some(sender);
                if let Some(info) = recipient {
                    // A plain call has no code to observe the running balance.
                    // Sei's intrinsic gas and transfer log are independent of
                    // it. Keep the first absolute write, then add only deltas.
                    let to = Address::from(tx.to().expect("checked payment"));
                    match changes.entry(to) {
                        btree_map::Entry::Vacant(slot) => {
                            slot.insert(AccountChange::default()).info = Some(info)
                        }
                        btree_map::Entry::Occupied(mut slot) => {
                            let payee = slot.get_mut().info.as_mut().expect("previous credit");
                            let Some(sum) = payee.balance.checked_add(tx.value()) else {
                                // The original VM must decide which payment fails.
                                return Ok(None);
                            };
                            payee.balance = sum;
                        }
                    }
                }
            }
            let Some(sum) = fees.checked_add(chunk.fees) else {
                return Ok(None);
            };
            fees = sum;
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
