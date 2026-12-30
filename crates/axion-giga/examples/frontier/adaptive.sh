#!/usr/bin/env bash
# Run from the repository root with LOADS set to the signed fixture directory.
set -euo pipefail
out=${1:-target/adaptive-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing the signed order and token fixtures}"
for f in flow-cross flow-shift erc20-disjoint clob-4; do
    test -f "$LOADS/$f/txs.bin" && test -f "$LOADS/$f/genesis.txt" || {
        echo "Missing fixture $f" >&2
        exit 1
    }
done
mkdir -p "$out"
python3 -B "$lab/holdout.py" "$LOADS"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
"$bin" "$LOADS/flow-holdout" 16000 500 8 4 1,26,32,33 > "$out/orders.csv"
"$bin" c-burst-32-4-9263,c-blend-32-4-9263,c-switch-32-4-9263,c-random-32-4-9263 3072 256 8 4 1,26,32,33 > "$out/changes.csv"
"$bin" c-second-16-4-7345,c-joint-16-4-882 9216 2304 8 4 1,26,32,33 > "$out/wide.csv"
"$bin" c-blend-64-4-2881,c-blend-64-8-2881,c-blend-64-16-2881 3072 256 8 4 1,26,33,34 > "$out/blend.csv"
"$bin" c-random-64-8-701,c-burst-64-8-701,c-switch-64-8-701 3072 256 8 4 1,26,33,34 > "$out/control.csv"
cold=$(printf 'c-blend-64-8-%s,' {4201..4216})
"$bin" "${cold%,}" 256 256 8 4 1,26,33,34 > "$out/cold.csv"
early=$(printf 'c-blend-64-8-%s,' {5701..5716})
"$bin" "${early%,}" 256 256 8 4 1,33,34,35 > "$out/early.csv"
export CHECK_OUTPUT=1
"$bin" "${early%,}" 256 256 8 1 33,34,35 > "$out/raw-early.csv"
"$bin" c-blend-64-4-2881,c-blend-64-8-2881,c-blend-64-16-2881,c-burst-64-8-701,c-random-64-8-701,c-switch-64-8-701 3072 256 8 1 35 > "$out/raw-35-small.csv"
"$bin" c-second-16-4-7345,c-joint-16-4-882 9216 2304 8 1 35 > "$out/raw-35-wide.csv"
"$bin" "$LOADS/flow-holdout,$LOADS/erc20-disjoint,$LOADS/clob-4" 20000 500 8 1 35 > "$out/raw-35-orders.csv"
"$bin" "${cold%,}" 256 256 8 1 33,34 > "$out/raw-cold.csv"
"$bin" c-blend-64-4-2881,c-blend-64-8-2881,c-blend-64-16-2881,c-burst-64-8-701,c-random-64-8-701,c-switch-64-8-701 3072 256 8 1 33,34 > "$out/raw-small.csv"
"$bin" c-second-16-4-7345,c-joint-16-4-882 9216 2304 8 1 33,34 > "$out/raw-wide.csv"
"$bin" "$LOADS/flow-holdout,$LOADS/erc20-disjoint,$LOADS/clob-4" 20000 500 8 1 33,34 > "$out/raw-orders.csv"
python3 -B "$lab/adaptive_report.py" "$out"
