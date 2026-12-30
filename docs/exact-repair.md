# Experimental ordered executor

Build support in the node and select the engine explicitly.

```sh
cargo build --release --locked -p axion-follow --bin axion --features exact-repair
target/release/axion node --exact-repair
```

Use the same home, chain and role settings as for a normal node. For a PQ build use
`--features pq,exact-repair`. The usual engine remains Block-STM even in a build
that includes the experiment. A node can also select the engine through
`AXION_EXACT_REPAIR=true` or `exact_repair = true` in the `[node]` section.
Selecting both sequential execution and exact repair is an error.

The node switch selects mode 2. The numbered scheduling experiments,
including the private storage comparisons, use the
[frontier replay](../crates/axion-giga/examples/frontier/README.md#private-storage-and-cached-partitions)
or `ExactRepair::with_mode`. They do not change the default engine.

## Execution

The engine shares Axion's VM workers, multiversion memory and fee accounting.
It replaces the STM task scheduler with bounded windows. In a window of up
to four transactions per worker, workers see the same published prefix.
A sender's later transactions in the window go directly to the ordered
publisher. Only that publisher applies writes, in the original order, after
checking the remaining gas, batch status and reads. A changed input causes
an ordered VM retry unless the executor can repair the result exactly.
The normal small-road thresholds and wide-fee interpreter selection apply.

The first repair rule recognises the complete runtime of a straight-line
contract that adds constants to one persistent slot. It accepts up to 16
repetitions of `PUSH slot, SLOAD, PUSH delta, ADD, PUSH slot, SSTORE` and
an optional final `STOP`. The ordered value must preserve every zero test
including intermediate writes. Addition modulo 2^256 preserves all equality
comparisons between those words. The publisher checks the target code hash,
the actual slot read and write, and all other reads. It never extrapolates
from a pair of observed values. Calls, logs, branches, native execution,
delegation and other unsupported effects cannot use this rule. General
transactions remain executable through normal validation and retry.

A local table of 256 buckets groups transactions by destination and selector.
The estimate credits the worker time saved on reuse and charges validation
and a share of worker time. After eight observations, a negative estimate
admits one in eight candidates to detect recovery. This estimate is a
scheduling heuristic. It cannot certify a read or a write. It is neither
persisted nor exchanged between nodes. The experiment does not implement
general dynamic slicing or nested call replay.

## Differential checks

```sh
export RAYON_NUM_THREADS=4
cargo test --locked -p axion-blockstm --features exact-repair
cargo test --locked -p axion-giga --features exact-repair --lib block::tests
cargo test --locked -p axion-follow --test cli --features exact-repair
cargo test --locked -p axion-follow --test cli
SPECS_DIR=../specs cargo test --locked -p axion-conformance --features pq,exact-repair --test vectors
```

The seeded suite compares both interpreters with sequential execution. The
hot-slot fixture also checks the publication path through
`ExactRepair::execute_with_stats`. A run that falls back to sequential
execution cannot satisfy its repair-count assertion. Giga block tests compare
legacy, state, BUD, receipt and application hashes.

## Replay and timing

Use the [parity tools](../parity/README.md) to generate the sei-chain
reference or download Giga blocks, then select the extra engine.

```sh
cargo run --locked --release -p axion-parity --features exact-repair -- target/parity/sei-chain.json exact-repair
cargo run --locked --release -p axion-giga-replay --features exact-repair -- --exact-repair blocks/*.json
```

For offline timing, use a sei-load input directory with `genesis.txt` and
`txs.bin`. Compare the same executable, input, road size and worker count.
Run with no other engine selectors set.

```sh
cargo build --locked --release -p axion-giga --features exact-repair --example ceiling
bench=target/release/examples/ceiling
"$bench" "$INPUT" 2000 8
SEQUENTIAL=1 "$bench" "$INPUT" 2000 8
EXACT_REPAIR=1 "$bench" "$INPUT" 2000 8
```

Check receipts and committed hashes before interpreting timings. Cheap
transfer roads can take the sequential path in both parallel engines.
`MIN_GAS=0` removes the gas threshold in the ceiling harness. The minimum
transaction count still applies.
