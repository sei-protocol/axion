//! Each worker's own copy of the code it runs.
//!
//! revm clones a contract's code, one `Arc`, on every account load and call
//! frame. Shared by all workers, that reference count and the code fields
//! beside it bounce between cores on every clone.

use std::cell::Cell;
use std::collections::HashMap;

use alloy_primitives::{Bytes, B256};
use revm::state::Bytecode;

/// The code bytes one worker copies per block. Past it, the worker runs the
/// shared code, so a block of many distinct contracts costs at most this
/// much per worker.
const BUDGET: usize = 1 << 20;

// A worker can run several short lanes for the same contract. Keep one
// independently analysed legacy program between lanes, including its jump
// table in the size limit. Never cache a state lookup or its result here.
const RETAINED: usize = 32 * 1024;

thread_local! {
    static LAST_LEGACY: Cell<Option<Bytecode>> = const { Cell::new(None) };
}

fn legacy_copy(code: &Bytecode) -> Bytecode {
    Bytecode::new_legacy(Bytes::copy_from_slice(code.original_byte_slice()))
}

/// The code one worker copied in this block, by code hash.
#[derive(Default)]
pub(crate) struct Codes {
    copies: HashMap<B256, Bytecode>,
    bytes: usize,
}

impl Codes {
    /// This worker's copy of the code whose hash is `hash`. `load` gives the
    /// shared code the first time, which is returned as is if empty or over
    /// budget.
    pub(crate) fn get<E>(
        &mut self,
        hash: B256,
        load: impl FnOnce() -> Result<Bytecode, E>,
    ) -> Result<Bytecode, E> {
        if let Some(copy) = self.copies.get(&hash) {
            return Ok(copy.clone());
        }
        let code = load()?;
        let size =
            code.bytecode().len() + code.legacy_jump_table().map_or(0, |t| t.as_slice().len());
        if code.is_empty() || self.bytes + size > BUDGET {
            return Ok(code);
        }
        self.bytes += size;
        let copy = match code.eip7702_address() {
            Some(address) => Bytecode::new_eip7702(address),
            None if size <= RETAINED => LAST_LEGACY
                .try_with(|slot| {
                    let copy = slot
                        .take()
                        .filter(|last| {
                            last.bytecode_ptr() != code.bytecode_ptr()
                                && last.original_byte_slice() == code.original_byte_slice()
                        })
                        .unwrap_or_else(|| legacy_copy(&code));
                    slot.set(Some(copy.clone()));
                    copy
                })
                .unwrap_or_else(|_| legacy_copy(&code)),
            None => legacy_copy(&code),
        };
        self.copies.insert(hash, copy.clone());
        Ok(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use std::convert::Infallible;

    fn in_fresh_lane(code: &Bytecode) -> Bytecode {
        Codes::default()
            .get(code.hash_slow(), || Ok::<_, Infallible>(code.clone()))
            .unwrap()
    }

    #[test]
    fn reuse_checks_the_loaded_program_and_stays_on_one_thread() {
        let program = Bytecode::new_legacy(Bytes::from_static(&[0x60, 0x03, 0x56, 0x5b, 0x00]));
        let first = in_fresh_lane(&program);
        assert_eq!(
            Codes::default().get(program.hash_slow(), || Err("read failed")),
            Err("read failed")
        );
        let again = in_fresh_lane(&program);
        assert_eq!(first.bytecode_ptr(), again.bytecode_ptr());
        let mut full = Codes {
            bytes: BUDGET,
            ..Codes::default()
        };
        let shared = full
            .get(program.hash_slow(), || Ok::<_, Infallible>(program.clone()))
            .unwrap();
        assert_eq!(shared.bytecode_ptr(), program.bytecode_ptr());
        assert!(full.copies.is_empty());

        let other = std::thread::scope(|s| s.spawn(|| in_fresh_lane(&program)).join().unwrap());
        assert_ne!(other.bytecode_ptr(), first.bytecode_ptr());

        // Even a loader supplying different bytes under the same key
        // must never inherit the old code or jump destinations.
        let changed = Bytecode::new_legacy(Bytes::from_static(&[0x60, 0x03, 0x56, 0x00, 0x00]));
        let replacement = Codes::default()
            .get(program.hash_slow(), || Ok::<_, Infallible>(changed.clone()))
            .unwrap();
        assert_eq!(replacement, changed);
        assert_eq!(replacement.legacy_jump_table(), changed.legacy_jump_table());
        let next = in_fresh_lane(&replacement);
        assert_ne!(next.bytecode_ptr(), replacement.bytecode_ptr());
    }

    #[test]
    fn retention_is_bounded_and_distinguishes_delegation_from_legacy_code() {
        let delegation = Bytecode::new_eip7702(Address::repeat_byte(0x42));
        let legacy = Bytecode::new_legacy(delegation.original_bytes());
        let first = in_fresh_lane(&legacy);
        assert!(first.is_legacy());
        assert!(in_fresh_lane(&delegation).is_eip7702());

        // The bytes fit exactly, the jump table puts it over the limit.
        let large = Bytecode::new_legacy(Bytes::from(vec![0; RETAINED]));
        assert_eq!(large.bytecode().len(), RETAINED);
        let left = in_fresh_lane(&large);
        let right = in_fresh_lane(&large);
        assert_ne!(left.bytecode_ptr(), right.bytecode_ptr());
        assert_eq!(first.bytecode_ptr(), in_fresh_lane(&legacy).bytecode_ptr());
    }

    #[test]
    fn a_worker_runs_its_own_copy_until_the_budget_is_spent() {
        let mut codes = Codes::default();
        let legacy = Bytecode::new_legacy(Bytes::from_static(&[0x60, 0x03, 0x56, 0x5b, 0x00]));
        let delegation = Bytecode::new_eip7702(Address::repeat_byte(0x11));
        for code in [&legacy, &delegation] {
            let copy = codes
                .get(code.hash_slow(), || Ok::<_, Infallible>(code.clone()))
                .unwrap();
            assert_eq!(&copy, code);
            assert_ne!(copy.bytecode_ptr(), code.bytecode_ptr());
            let again = codes
                .get::<Infallible>(code.hash_slow(), || unreachable!("copied"))
                .unwrap();
            assert_eq!(again.bytecode_ptr(), copy.bytecode_ptr());
        }
        let empty = Bytecode::new();
        assert!(codes
            .get(empty.hash_slow(), || Ok::<_, Infallible>(empty.clone()))
            .unwrap()
            .is_empty());
        assert!(!codes.copies.contains_key(&empty.hash_slow()));

        let large = Bytecode::new_legacy(Bytes::from(vec![0x5b; BUDGET]));
        let shared = codes
            .get(large.hash_slow(), || Ok::<_, Infallible>(large.clone()))
            .unwrap();
        assert_eq!(shared.bytecode_ptr(), large.bytecode_ptr());
    }
}
