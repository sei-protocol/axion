//! Two-word KECCAK256 inputs often repeat when a contract reads and
//! updates a mapping. Only the digest of the bytes is reusable. Every
//! storage access still goes through the journal and the worker's DB.
use alloy_primitives::{keccak256, U256};
use revm::interpreter::{
    instructions::system,
    interpreter::{resize_memory, EthInterpreter},
    Host, InstructionContext, InstructionExecResult, InstructionResult,
};
use std::cell::RefCell;

const LEN: usize = 64;

// The last two inputs cover a read/write pair for each side of a
// transfer. Bound the scratch space independently of the contract.
struct Recent {
    entries: [Option<([u8; LEN], U256)>; 2],
    next: usize,
}

impl Recent {
    fn digest(&mut self, input: &[u8; LEN]) -> U256 {
        for (i, entry) in self.entries.iter().enumerate() {
            if let Some((key, digest)) = entry {
                if key == input {
                    self.next = i ^ 1;
                    return *digest;
                }
            }
        }
        let digest = keccak256(input).into();
        self.entries[self.next] = Some((*input, digest));
        self.next ^= 1;
        digest
    }
}

thread_local! {
    static RECENT: RefCell<Recent> = const { RefCell::new(Recent { entries: [None, None], next: 0 }) };
}

/// The instruction table already charged the static cost. Preserve
/// revm's pop, word charge, offset check and memory expansion order
/// even when the exact same input was just hashed.
pub(super) fn keccak<H: Host>(
    ctx: InstructionContext<'_, H, EthInterpreter>,
) -> InstructionExecResult {
    if ctx.interpreter.stack.peek(1) != Ok(U256::from(LEN)) {
        return system::keccak256(ctx);
    }
    let vm = ctx.interpreter;
    let ([offset], top) = vm
        .stack
        .popn_top()
        .ok_or(InstructionResult::StackUnderflow)?;
    let params = ctx.host.gas_params();
    revm::interpreter::gas!(vm, params.keccak256_cost(LEN));
    let offset = revm::interpreter::as_usize_or_fail!(vm, offset);
    resize_memory(&mut vm.gas, &mut vm.memory, params, offset, LEN)?;
    let bytes = vm.memory.slice_len(offset, LEN);
    let input = bytes.as_ref().try_into().expect("two words");
    *top = RECENT.with_borrow_mut(|cache| cache.digest(input));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::{
        bytecode::{opcode::KECCAK256, Bytecode},
        interpreter::{
            gas_table, host::DummyHost, instruction_table, Gas, Instruction, Interpreter,
        },
        primitives::{hardfork::SpecId, Bytes},
    };

    // Execute one real table step including the static gas charge. Compare
    // the whole gas tracker, stack and memory even when the opcode fails.
    fn check(stack: &[U256], initial: &[u8], limit: u64) -> InstructionExecResult {
        let run = |cached: bool| {
            let mut table = instruction_table::<EthInterpreter, DummyHost>();
            if cached {
                table[KECCAK256 as usize] = Instruction::new(keccak);
            }
            let mut host = DummyHost::new(SpecId::OSAKA);
            let mut vm = Interpreter::default()
                .with_bytecode(Bytecode::new_legacy(Bytes::from_static(&[KECCAK256])));
            vm.gas = Gas::new(limit);
            if !initial.is_empty() {
                vm.resize_memory(host.gas_params(), 0, initial.len())
                    .unwrap();
                vm.memory.set(0, initial);
            }
            for &word in stack {
                assert!(vm.stack.push(word));
            }
            let result = vm.step(&table, &gas_table(), &mut host);
            let bytes = vm.memory.context_memory().to_vec();
            (result, vm.gas, vm.stack.data().clone(), bytes)
        };
        let expected = run(false);
        assert_eq!(run(true), expected);
        assert_eq!(run(true), expected);
        expected.0
    }

    #[test]
    fn hitting_an_input_keeps_it_across_the_next_replacement() {
        let mut cache = Recent {
            entries: [None, None],
            next: 0,
        };
        let [a, b, c] = [[0; LEN], [1; LEN], [2; LEN]];
        for key in [a, b, a, c] {
            assert_eq!(cache.digest(&key), U256::from_be_bytes(keccak256(key).0));
        }
        let present = |key| cache.entries.iter().flatten().any(|(k, _)| k == key);
        assert!(present(&a) && present(&c) && !present(&b));
    }

    #[test]
    fn reuse_requires_all_64_bytes_to_match() {
        let mut bytes = [0; LEN];
        let stack = [U256::from(LEN), U256::ZERO];
        check(&stack, &bytes, 48).unwrap();
        for i in 0..LEN {
            bytes[i] ^= 0xff;
            check(&stack, &bytes, 48).unwrap();
        }
        // Identical bytes at an unaligned offset after a memory expansion.
        let mut shifted = vec![0];
        shifted.extend(bytes);
        check(&[U256::from(LEN), U256::from(1)], &shifted, 51).unwrap();
    }

    #[test]
    fn repeated_inputs_pay_for_hashing_and_memory_growth() {
        let stack = [U256::from(LEN), U256::ZERO];
        check(&stack, &[], 48).unwrap();
        for limit in 29..=48 {
            for initial in [&[][..], &[0; 32], &[0; LEN]] {
                assert_eq!(check(&stack, initial, limit).is_ok(), limit == 48);
            }
        }
        let shifted = [U256::from(LEN), U256::from(1)];
        assert_eq!(check(&shifted, &[], 50), Err(InstructionResult::MemoryOOG));
        check(&shifted, &[], 51).unwrap();
    }

    #[test]
    fn operand_errors_and_other_lengths_match_revm() {
        for stack in [&[][..], &[U256::ZERO]] {
            assert_eq!(
                check(stack, &[], 100),
                Err(InstructionResult::StackUnderflow)
            );
        }
        for len in [0, 1, 32, 63, 64, 65, 128] {
            let len = U256::from(len);
            check(&[len, U256::from(3)], &[0xa5; 96], 100).unwrap();
            assert_eq!(check(&[len, U256::MAX], &[], 100).is_ok(), len.is_zero());
        }
        assert_eq!(
            check(&[U256::MAX, U256::ZERO], &[], 100),
            Err(InstructionResult::InvalidOperandOOG)
        );
        // A representable offset can still overflow the end of the range.
        let stack = [U256::from(7), U256::from(LEN), U256::from(usize::MAX)];
        assert_eq!(check(&stack, &[], 100), Err(InstructionResult::MemoryOOG));
        // Insufficient dynamic gas takes precedence over a bad offset.
        assert_eq!(
            check(&[U256::from(LEN), U256::MAX], &[], 41),
            Err(InstructionResult::OutOfGas)
        );
    }
}
