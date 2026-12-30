//! Cold-start diagnostic. Only a scheduling hint escapes this function.
//! A successful sample does not authorize publication on the real road.
use super::*;

const SERIAL: usize = 0;
const STM: usize = 1;
const SLICE: usize = 2;

pub(super) fn sample(
    vm: Interpreter,
    env: &Env,
    txs: &[DecodedTx],
    state: &dyn PreState,
    natives: &dyn Natives,
) -> Option<usize> {
    // Limit both the memory footprint and extra speculative work. A mixed
    // prefix, a rejection or an execution error provides no usable signal.
    let prefix = &txs[..txs.len().min(16)];
    let first = prefix.first()?;
    let target = first.to()?;
    let selector = first.input().get(..4)?;
    if natives.addresses().contains(&Address::from(target)) {
        return None;
    }
    let mut ids = [0usize; 3];
    let mut count = 0;
    for (i, tx) in prefix.iter().enumerate() {
        if tx.to() != Some(target)
            || tx.input().len() != first.input().len()
            || tx.input().get(..4)? != selector
            || tx.input().len() > 8192
            || tx.value() != first.value()
            || tx.gas_limit() > 8_000_000
            || tx.authorization_list().is_some()
            || tx.is_registry()
        {
            return None;
        }
        if ids[..count].iter().any(|&j| prefix[j].sender == tx.sender) {
            continue;
        }
        ids[count] = i;
        count += 1;
        if count == ids.len() {
            break;
        }
    }
    if count < ids.len() {
        return None;
    }
    let [opening, a, b] = ids;
    let block = Block::new(vm, env, &prefix[..=b], state, natives, 0).ok()?;
    block.with_worker(|worker| {
        let mut execute = |id| {
            let trial = worker.execute(&block, id).ok()?;
            matches!(&trial.0.outcome, Outcome::Executed(result) if result.is_success())
                .then_some(trial)
        };
        // Mirror the publisher's first transaction. A newly initialized
        // slot may have different SSTORE costs on the first update only.
        let (_, initial) = execute(opening)?;
        block.memory.record(opening, initial);
        // Produce two trials on the same prefix before publishing either.
        let (_, writes_a) = execute(a)?;
        let (mut run_b, mut writes_b) = execute(b)?;
        block.memory.record(a, writes_a);
        match block.memory.validate(b, &run_b.reads).ok()? {
            None => Some(STM),
            Some(ConflictKind::Account) => Some(SERIAL),
            Some(ConflictKind::Slot) => {
                let mut stats = RepairStats::default();
                let repaired = cache::Traces::default()
                    .repair(&block, b, &mut run_b, &mut writes_b, &mut stats, 2)
                    .is_some();
                Some(if repaired { SLICE } else { SERIAL })
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{hex, B256};
    use axion_engine::NoNatives;
    use axion_executor::{ChainSpec, FlatState, ForkSchedule};
    use axion_state_layout::{balance_key, code_hash_key, code_key, flat::Write};

    fn calls() -> Vec<DecodedTx> {
        (1..=3)
            .map(|id| {
                // A legacy call with a constant selector, an extra input byte
                // and a different recovered sender for each transaction.
                let mut raw = vec![0xe5, 0x80, 1, 0x83, 3, 0x0d, 0x40, 0x94];
                raw.extend([0xcc; 20]);
                raw.extend([0x80, 0x85, 1, 2, 3, 4, id, 27, 1, 1]);
                axion_evm_tx::decode(&raw).unwrap()
            })
            .collect()
    }
    fn probe(vm: Interpreter, txs: &[DecodedTx], code: &[u8]) -> Option<usize> {
        let target = [0xcc; 20];
        let mut writes = vec![
            Write {
                key: code_key(&target).to_vec(),
                value: Some(code.to_vec()),
            },
            Write {
                key: code_hash_key(&target).to_vec(),
                value: Some(keccak256(code).to_vec()),
            },
        ];
        for tx in txs {
            writes.push(Write {
                key: balance_key(&tx.sender).to_vec(),
                value: Some(U256::from(1_000_000).to_be_bytes::<32>().to_vec()),
            });
        }
        let mut state = FlatState::new();
        state.apply(0, &writes).unwrap();
        let chain = ChainSpec {
            chain_id: 713715,
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
            h_batch: Some(0),
        };
        let env = Env {
            chain_id: chain.chain_id,
            spec: chain.spec_at(0),
            number: 5,
            timestamp: 1700000000,
            time_nanos: 1700000000000000000,
            gas_limit: 30000000,
            coinbase: Address::repeat_byte(0xcb),
            base_fee: U256::from(1),
            prevrandao: B256::repeat_byte(1),
            parent_hash: B256::repeat_byte(2),
            epoch: None,
            closing_epoch: None,
        };
        let decision = sample(vm, &env, txs, &state, &NoNatives);
        assert!(PreState::storage(&state, Address::from(target), U256::ZERO)
            .unwrap()
            .is_zero());
        decision
    }

    #[test]
    fn sample_distinguishes_private_slots_shared_updates_and_path_changes() {
        let txs = calls();
        for vm in [Interpreter::Revm, Interpreter::Evm2] {
            assert_eq!(probe(vm, &txs, &hex!("3354600101335500")), Some(STM));
            // The first increment opens the slot. The next pair is repairable.
            assert_eq!(probe(vm, &txs, &hex!("5f546001015f5500")), Some(SLICE));
            // A branch on the low bit changes on every update.
            assert_eq!(
                probe(vm, &txs, &hex!("5f54600101805f55600116600f57005b00")),
                Some(SERIAL)
            );
            assert_eq!(probe(vm, &txs, &hex!("5f5ffd")), None);
            assert_eq!(probe(vm, &txs[..2], &hex!("5f546001015f5500")), None);
        }
    }
}
