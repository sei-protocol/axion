//! The session commitments and reveals this member took, waiting for its
//! lane. They have no nonce, so the pool, which orders by it, cannot hold
//! them.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

/// The most bytes that wait.
const MAX_BYTES: usize = 64 << 20;

#[derive(Default)]
pub struct Queue {
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    /// Each with the gas the bodies it reveals declare.
    raws: VecDeque<(Vec<u8>, u64)>,
    bytes: usize,
}

impl Queue {
    /// Queues `raw` for the lane, unless the queue is full.
    pub fn submit(&self, raw: Vec<u8>, gas: u64) -> bool {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if waiting.bytes + raw.len() > MAX_BYTES {
            return false;
        }
        waiting.bytes += raw.len();
        waiting.raws.push_back((raw, gas));
        true
    }

    pub fn has_ready(&self) -> bool {
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        !waiting.raws.is_empty()
    }

    /// Takes up to `count` of what waits, oldest first, that fit in `bytes`
    /// and `gas`, with the gas taken. The first is taken whatever its size.
    pub fn take_ready(&self, count: usize, bytes: usize, gas: u64) -> (Vec<Vec<u8>>, u64) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut out, mut used_bytes, mut used_gas) = (Vec::new(), 0usize, 0u64);
        while let Some((raw, wanted)) = waiting.raws.front() {
            let (b, g) = (used_bytes + raw.len(), used_gas.saturating_add(*wanted));
            if out.len() >= count || (!out.is_empty() && (b > bytes || g > gas)) {
                break;
            }
            (used_bytes, used_gas) = (b, g);
            out.push(waiting.raws.pop_front().expect("the front").0);
        }
        waiting.bytes -= used_bytes;
        (out, used_gas)
    }
}
