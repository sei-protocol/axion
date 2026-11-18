//! Each worker's own copy of the code it runs.
//!
//! revm clones a contract's code, one `Arc`, on every account load and call
//! frame. Shared by all workers, that reference count and the code fields
//! beside it bounce between cores on every clone.

use std::collections::HashMap;

use alloy_primitives::{Bytes, B256};
use revm::state::Bytecode;

/// The code bytes one worker copies per block. Past it, the worker runs the
/// shared code, so a block of many distinct contracts costs at most this
/// much per worker.
const BUDGET: usize = 1 << 20;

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
            None => Bytecode::new_legacy(Bytes::copy_from_slice(code.original_byte_slice())),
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
