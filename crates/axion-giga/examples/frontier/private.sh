#!/usr/bin/env bash
# Run from the repository root with LOADS set to the signed fixture directory.
set -euo pipefail
out=${1:-target/private-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing the signed order fixtures}"
for f in flow-holdout flow-zipf flow-tail clob-2 clob-4 clob-8; do
    test -s "$LOADS/$f/txs.bin" && test -s "$LOADS/$f/genesis.txt" || {
        echo "Missing fixture $f" >&2
        exit 1
    }
done
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
mixed="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
books="$LOADS/clob-2,$LOADS/clob-4,$LOADS/clob-8"
export PAIRED=1
unset CHECK_OUTPUT
"$bin" "$mixed" 20000 500 8 4 1,45,49,50 > "$out/first.csv"
CHECK_OUTPUT=1 "$bin" "$mixed" 20000 500 8 1 51 > "$out/quick.csv"
"$bin" "$mixed" 20000 500 8 4 1,45,50,51 > "$out/lean.csv"
CHECK_OUTPUT=1 "$bin" "$books" 20000 500 8 1 52 > "$out/market-check.csv"
"$bin" "$books" 20000 500 8 4 1,51,52,17 > "$out/markets.csv"
python3 -B "$lab/private_report.py" "$out"
