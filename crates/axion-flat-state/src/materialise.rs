//! Isolate logical diff and physical staging from execution, hashing and apply.
//! Run with RAYON_NUM_THREADS=8 cargo test --release -p axion-flat-state
//! --lib materialise::compare -- --exact --ignored --nocapture

use std::collections::BTreeMap;
use std::time::Instant;

use alloy_primitives::{Address, U256};
use axion_engine::AccountChange;
use revm::state::AccountInfo;

use crate::{diff_staged, diff_writes, FlatState};

fn changes(accounts: usize, slots: usize, height: u64) -> BTreeMap<Address, AccountChange> {
    let mut changes = BTreeMap::new();
    for i in 0..accounts {
        let mut addr = [0; 20];
        addr[12..].copy_from_slice(&(i as u64).to_be_bytes());
        let info = AccountInfo {
            balance: U256::from(height),
            nonce: height,
            ..Default::default()
        };
        let storage = (0..slots)
            .map(|key| (U256::from(key), U256::from(height)))
            .collect();
        changes.insert(
            Address::from(addr),
            AccountChange {
                info: Some(info),
                storage,
                storage_reset: false,
            },
        );
    }
    changes
}

#[test]
#[ignore = "paired materialisation timings on synthetic engine output"]
fn compare() {
    const WARMUP: usize = 4;
    const PAIRS: usize = 40;
    println!("case,pairs,wins,median_diff_ns,median_stage_ns,median_split_ns,median_fused_ns");
    for (name, accounts, slots) in [("accounts", 1000, 0), ("slots", 4, 1024), ("mixed", 500, 4)] {
        // Rewrite existing account fields and a mix of existing and new slots.
        let mut state = FlatState::new();
        let seed = changes(accounts, slots / 2, 1);
        let writes = diff_writes(state.view(), &|_| None, &seed).unwrap();
        state.apply(1, &writes).unwrap();
        let view = state.view();
        let input = changes(accounts, slots, 2);
        let split = || {
            let start = Instant::now();
            let writes = diff_writes(view, &|_| None, &input).unwrap();
            let diff = start.elapsed().as_nanos();
            let pending = view.stage(2, &[("evm", &writes)]).unwrap();
            (start.elapsed().as_nanos(), diff, writes, pending)
        };
        let fused = || {
            let start = Instant::now();
            let (writes, pending) = diff_staged(view, &|_| None, &input, 2).unwrap();
            (start.elapsed().as_nanos(), writes, pending)
        };
        let mut samples = Vec::with_capacity(PAIRS);
        let mut wins = 0;
        for i in 0..WARMUP + PAIRS {
            let (old, new) = if i.is_multiple_of(2) {
                (split(), fused())
            } else {
                let new = fused();
                (split(), new)
            };
            let (total, diff, writes, pending) = old;
            let (elapsed, other_writes, other_pending) = new;
            assert_eq!(writes, other_writes);
            assert_eq!(pending.changes(), other_pending.changes());
            if i >= WARMUP {
                samples.push([diff, total - diff, total, elapsed]);
                wins += usize::from(elapsed < total);
            }
        }
        let [diff, stage, total, elapsed] = [0, 1, 2, 3].map(|column| {
            samples.sort_unstable_by_key(|row| row[column]);
            u128::midpoint(samples[PAIRS / 2 - 1][column], samples[PAIRS / 2][column])
        });
        println!("{name},{PAIRS},{wins},{diff},{stage},{total},{elapsed}");
    }
}

#[test]
fn materialisation_reuses_the_original_backing_rows() {
    use crate::{Row, Rows, StateReadError};
    use std::sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    };

    struct Backing {
        data: axion_state_layout::flat::Entries,
        reads: AtomicUsize,
    }

    impl Rows for Backing {
        fn get(&self, key: &[u8]) -> Result<Option<Row>, StateReadError> {
            self.reads.fetch_add(1, Relaxed);
            Rows::get(&self.data, key)
        }

        fn prefixed(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Row)>, StateReadError> {
            self.data.prefixed(prefix)
        }
    }

    let mut seed = FlatState::new();
    let writes = diff_writes(seed.view(), &|_| None, &changes(500, 2, 1)).unwrap();
    seed.apply(1, &writes).unwrap();
    let base = Arc::new(Backing {
        data: seed.entries(),
        reads: AtomicUsize::default(),
    });
    let state = FlatState::over(base.clone(), seed.lattice().clone()).unwrap();
    let view = state.view();
    let input = changes(500, 4, 2);
    let writes = diff_writes(view, &|_| None, &input).unwrap();
    let split = view.stage(2, &[("evm", &writes)]).unwrap();
    let before = base.reads.swap(0, Relaxed);
    let (other, fused) = diff_staged(view, &|_| None, &input, 2).unwrap();
    // Per account, one account read, one code read and four slot reads.
    // The second pass used to reread the account and all four slots.
    assert_eq!(base.reads.load(Relaxed), 500 * 6);
    assert_eq!(before, 500 * 11);
    assert_eq!(writes, other);
    assert_eq!(split.changes(), fused.changes());
}

/// Time point reads and the traversal supplied to a layer save separately.
/// The signed follower replay exercises reads but has no disk recording.
#[test]
#[ignore = "resident and frozen account lookups and ordered save traversal"]
fn resident_accounts() {
    use axion_state_layout::flat::{self, AccountRow, Database};
    use std::hint::black_box;

    const N: usize = 32768;
    let addresses: Vec<[u8; 20]> = (0..N)
        .map(|i| {
            alloy_primitives::keccak256(i.to_be_bytes())[..20]
                .try_into()
                .unwrap()
        })
        .collect();
    let entries = addresses
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            let row = AccountRow {
                nonce: (i as u64 + 1).to_be_bytes(),
                ..Default::default()
            };
            (
                flat::account_row_key(addr).to_vec(),
                (Database::Account, row.encode(1).unwrap()),
            )
        })
        .collect();
    let mut state = FlatState::from_entries(entries);
    let read = |state: &FlatState| {
        let start = Instant::now();
        let sum: u64 = addresses
            .iter()
            .map(|addr| state.nonce(addr).unwrap())
            .sum();
        let nanos = start.elapsed().as_nanos();
        assert_eq!(sum, (N as u64 + 1) * N as u64 / 2);
        nanos
    };
    let mut samples = Vec::new();
    for _ in 0..12 {
        samples.push(read(&state));
    }
    let layer = state.freeze();
    for (i, resident) in samples.into_iter().enumerate() {
        let frozen = read(&state);
        let start = Instant::now();
        let mut count = 0;
        for row in layer.shared_changes() {
            black_box(row);
            count += 1;
        }
        let save = start.elapsed().as_nanos();
        assert_eq!(count, N);
        println!("accounts,{i},{resident},{frozen},{save}");
    }
}
