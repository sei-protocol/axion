use super::*;
use axion_evm_tx::PQ_REGISTRY;

struct Base;

impl PreState for Base {
    fn account(&self, _: Address) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(Some(AccountInfo::default()))
    }

    fn storage(&self, _: Address, _: U256) -> Result<U256, StateReadError> {
        Ok(U256::from(7))
    }

    fn code_by_hash(&self, _: B256) -> Result<Bytecode, StateReadError> {
        Ok(Bytecode::default())
    }
}

#[test]
fn restored_writes_match_ordinary_publication_at_every_prefix() {
    for compact in [false, true] {
        check_install(compact);
    }
}

fn check_install(compact: bool) {
    let a = Address::repeat_byte(0x11);
    let miner = Address::repeat_byte(0x22);
    let fast = Memory::new(&Base, 5, miner);
    let reference = Memory::new(&Base, 5, miner);
    let slot = |addr, key, value: u64| (Location::Slot(addr, key), Entry::Slot(U256::from(value)));
    let fee = |value: u64| (Location::Account(miner), Entry::Credit(U256::from(value)));
    let account = |addr, nonce| {
        (
            Location::Account(addr),
            Entry::Account(Some(AccountInfo {
                nonce,
                ..Default::default()
            })),
        )
    };
    let writes = |tx| match tx {
        0 => vec![account(a, 1), slot(a, U256::ZERO, 11), fee(1)],
        1 => vec![account(a, 2), slot(a, U256::ZERO, 22), fee(2)],
        2 => vec![
            (Location::Reset(a), Entry::Reset),
            slot(a, U256::ONE, 33),
            slot(PQ_REGISTRY, U256::ZERO, 44),
            fee(4),
        ],
        3 => vec![
            account(miner, 3),
            (Location::Account(a), Entry::Account(None)),
        ],
        4 => vec![slot(a, U256::ONE, 55), fee(8)],
        _ => unreachable!(),
    };
    let check = || {
        assert_eq!(fast.changes().unwrap(), reference.changes().unwrap());
        for i in 0..=5 {
            assert_eq!(
                fast.registry_written_before(i),
                reference.registry_written_before(i)
            );
            for addr in [a, miner, PQ_REGISTRY] {
                assert_eq!(
                    fast.account(addr, i).unwrap(),
                    reference.account(addr, i).unwrap()
                );
                for key in [U256::ZERO, U256::ONE] {
                    assert_eq!(
                        fast.storage(addr, key, i).unwrap(),
                        reference.storage(addr, key, i).unwrap()
                    );
                }
            }
        }
    };
    // Install later versions first, as when independent workers finish out of order.
    for tx in [4, 2, 0, 3, 1] {
        if compact {
            fast.install_compact(tx, writes(tx));
        } else {
            fast.install_first(tx, writes(tx));
        }
        reference.record(tx, writes(tx));
    }
    check();
    fast.restore_suffix(1, 4);
    fast.restore_suffix(1, 4);
    for tx in [0, 4] {
        assert!(fast.written[tx].lock().unwrap().is_empty());
    }
    for tx in 1..4 {
        let keys = |memory: &Memory<'_>| {
            let written = memory.written[tx].lock().unwrap();
            let keys = written.iter().copied().collect::<HashSet<_>>();
            assert_eq!(keys.len(), written.len());
            keys
        };
        assert_eq!(keys(&fast), keys(&reference));
        let replacement = || if tx == 2 { vec![fee(16)] } else { Vec::new() };
        assert_eq!(
            fast.record(tx, replacement()),
            reference.record(tx, replacement())
        );
        check();
    }
    // The later window must not resurrect withdrawn locations or lose the last fee.
    fast.restore_suffix(4, 5);
    assert!(fast.written[2].lock().unwrap().is_empty());
    fast.record(4, Vec::new());
    reference.record(4, Vec::new());
    check();
}
