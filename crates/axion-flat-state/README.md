# Materialising an EVM diff

Giga previously turned final engine changes into ordered logical writes,
then passed the writes through the generic FlatKV staging path. That path
looked up the old rows again and grouped the account fields by physical key.

`plan_cut_staged` now returns both outputs. A worker reads an account, its
code and the affected slots from the same view that execution used. It
keeps the original row for the lattice delta and BUD, and emits the
replacement at the block height alongside the logical writes. A row
returned by value from a backing store moves into the pending change.
A borrowed row is copied only if it changes.

## Why the orders agree

The engine has already reduced the block to a map of final account changes
and a map of slots for each address. These maps give each address and slot
one position. Fixed-width big-endian slot keys preserve numerical order.
Workers process contiguous ranges, and the final merge preserves their
order within each prefix.

| Output | Key order |
| --- | --- |
| Logical EVM writes | Storage, code, code hash, nonce, balance |
| Physical FlatKV rows | Storage, code, account |

An account row starts with its stored fields. Only changed fields are
overwritten. A balance seen through the missing-account rule participates
in the comparison, but cannot appear in the stored row just because a nonce
changed. A reset adds implicit zeroes only for slots absent from the final
slot map. Explicit restorations and no-ops retain their old semantics.

The generic path remains available for arbitrary writes. When an upgrade
appends clears, Giga restages the complete ordered write list against the
original view so the clear wins even if the EVM just wrote the same slot.
The cursor is still deferred to sealing. Revision checks, apply order,
receipt generation and commitment formats are unchanged.

## Measurements

Reference tree from [1868bf6](https://github.com/sei-protocol/axion/commit/1868bf6fd73433024105e2835695c4e047647edd).
Rust 1.101.0, release builds, nine available logical CPUs and eight Rayon
workers. These are local replays on a shared host.

### Isolated materialisation

Both sides use the new diff traversal. The split path produces logical
writes and calls `View::stage`. The fused path calls `diff_staged`. This
isolates the effect of fusing the two passes. Each pair checks all logical
writes and every old and new row outside the timer. Times are the median
of four run medians, with 40 alternating pairs per run after four warmups.
Each account changes its nonce and balance. Half the slots already exist.

| Engine changes | Split µs | Fused µs | Time saved | Wins / pairs |
| --- | ---: | ---: | ---: | ---: |
| 1,000 accounts | 789 | 315 | 60.0% | 160 / 160 |
| 4 accounts × 1,024 slots | 1,055 | 834 | 20.9% | 140 / 160 |
| 500 accounts × 4 slots | 789 | 382 | 51.6% | 157 / 160 |

For the mixed case the backing-store regression test counts 5,500 point
reads on the split path and 3,000 on the fused path. Both read each
account, code row and slot. The split path then rereads 500 account rows
and 2,000 slots. This is a count of calls to the backing store. It does
not measure disk I/O. Keeping parallel slot batches separate until the
final merge also avoids copying them through a temporary per-contract
buffer.

### Signed roads

The [stage harness](../axion-giga/examples/frontier/stages.py) alternated
which build went first on each road and pass. Roads contained 500 signed
transactions. Mixed uses mode 51 over holdout, Zipf and tail, four passes.
Stock uses BlockSTM over native transfers and three ERC-20 schedules, two
passes. All 768 road pairs agreed on counts, gas and the application,
legacy, state, receipt and BUD hashes.

| Workload | Interval | Before s | After s | Elapsed change | Wins / pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| Mixed | Engine return to plan completion | 0.886 | 0.584 | −34.1% | 419 / 448 |
| Mixed | Entire plan | 3.599 | 3.350 | −6.9% | 315 / 448 |
| Mixed | Decode through apply | 6.698 | 6.369 | −4.9% | 292 / 448 |
| Stock | Engine return to plan completion | 0.331 | 0.182 | −45.1% | 310 / 320 |
| Stock | Entire plan | 1.182 | 1.096 | −7.3% | 234 / 320 |
| Stock | Decode through apply | 3.010 | 3.015 | +0.15% | 231 / 320 |

The interval after engine return includes fees, receipts and other work.
The three rows per workload are nested. The mixed replay took less time in
each pass. The stock replay had one faster and one slower pass, with
little aggregate movement. Differences outside the changed stage include
scheduler and host noise.

### Follower replay

The follower harness runs the real worker pools, overlaps decoding with
planning and sealing, and applies the pending rows. It supplies prefetched
signed input and checks each road against sequential execution. Each pass used
56,000 mixed transactions per build, with an empty sender cache. We ran four pairs
with the system allocator. We doubled the mimalloc run to eight pairs
after a single pair accounted for 79% of the saving in the first four.
The table reports total seconds for each run. Planning overlaps with
sealing. Timings exclude network, consensus and durable storage. Compare
builds within each allocator run. The runs used the same shared machine
at different times.

| Allocator | Interval | Before s | After s |
| --- | --- | ---: | ---: |
| System | Plan | 5.932 | 5.574 |
| System | Seal | 2.686 | 2.878 |
| System | Apply | 0.386 | 0.529 |
| System | Wall | 6.475 | 6.304 |
| mimalloc | Plan | 11.214 | 11.032 |
| mimalloc | Seal | 5.165 | 5.608 |
| mimalloc | Apply | 0.799 | 0.793 |
| mimalloc | Wall | 12.320 | 12.150 |

The system build saved 2.7% across four pairs and won three. Apply took
37% longer in aggregate. The mimalloc build saved 1.4% across eight pairs
and won five. Its first four pairs saved 7.6% and the next four took 5.4%
longer. Dropping just the largest win would reverse the aggregate result.
The end-to-end follower gain is inconclusive.

Sealing took longer in all eight mimalloc pairs, up 8.6% overall, even
though the stage harness measured lower seal time on mixed workloads.
The time the sealer spent waiting for the next plan fell from 5.169 to
4.576 seconds. Follow-up measurements should isolate the work done on
pending rows while the next plan runs. All 872 eligible successors were
ready on both builds, so waiting for decoded input cannot explain this
difference.

## Reproduce

From the repository root use the signed fixtures described in the
[frontier README](../axion-giga/examples/frontier/README.md). Set `LOADS`
to their parent directory. Build the reference outside the working tree.

```sh
set -eu
export RAYON_NUM_THREADS=8
base=1868bf6fd73433024105e2835695c4e047647edd
ref=$(mktemp -d)
git archive "$base" | tar -xf - -C "$ref"
lab=crates/axion-giga/examples/frontier
mixed="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
stock="$LOADS/transfer,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/erc20-transfer"
for round in 1 2 3 4; do
    cargo test --release --locked -p axion-flat-state --lib materialise::compare \
        -- --exact --ignored --nocapture
done
for dir in "$ref" .; do
    (cd "$dir" && cargo build --release --locked --target-dir target \
        -p axion-giga --features pq,exact-repair --example frontier)
done
bin=target/release/examples/frontier
unset CHECK_OUTPUT RECOVERY_ONLY
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$mixed" 20000 500 8 4 51 > target/mixed.csv
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$stock" 20000 500 8 2 1 > target/stock.csv
python3 "$lab/stages_report.py" target/mixed.csv
python3 "$lab/stages_report.py" target/stock.csv
```

For the [overlapped replay](../axion-pipeline/bench/README.md), use
`PROFILES=0 PASSES=1 ENGINE=51 ROAD=500` with eight workers in each pool.
Run four pairs of processes over the mixed fixtures, reversing the build
order each time. Use `overlap.py` with all log paths from one build and one
allocator at a time. The stage harness and Axion binary use mimalloc.
The default pipeline test uses the system allocator.

For the allocator sensitivity check, work in two disposable checkouts of
the revisions being compared. Apply the same two test-only changes to each
checkout before rebuilding the test binaries. Add `mimalloc = "=0.1.52"`
under `[dev-dependencies]` in `crates/axion-pipeline/Cargo.toml` and append
the following to `crates/axion-pipeline/src/bench/overlap.rs`.

```rust
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
```

Refresh the workspace lockfile with `cargo metadata --format-version 1`.
The only lockfile change should add the existing mimalloc package to the
pipeline dependency list. Run eight alternating pairs for this comparison.
These allocator changes were confined to the comparison builds.
