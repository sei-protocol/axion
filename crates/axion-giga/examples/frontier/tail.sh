#!/usr/bin/env bash
# From the Axion root. Generate the three signed inputs as described in README.md.
set -euo pipefail
out=${1:-target/tail-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing the signed order fixtures}"
orders="$LOADS/flow-tail,$LOADS/flow-zipf"
all="$orders,$LOADS/flow-holdout"
components=c-tail-32-8-1234,c-tail-32-4-3456,c-tail-32-8-7654
for d in flow-tail flow-zipf flow-holdout; do
    test -s "$LOADS/$d/txs.bin" && test -s "$LOADS/$d/genesis.txt"
done
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
"$bin" "$LOADS/flow-holdout" 16000 500 8 4 44,45,46,1 >"$out/control.csv"
"$bin" "$components" 3072 256 8 4 44,45 >"$out/synthetic.csv"
"$bin" "$orders" 20000 500 8 4 44,45,46,1 >"$out/orders.csv"
"$bin" "$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail" 20000 500 8 6 44,45,47 >"$out/final.csv"
export CHECK_OUTPUT=1
"$bin" "$all" 20000 500 8 1 45,46,47 >"$out/raw.csv"
"$bin" "$components,c-flip-64-8-2143,c-switch-64-8-5491,c-blend-64-8-5491,c-decoy-64-8-5491,c-depth-64-8-5491" 3072 256 8 1 47 >"$out/raw-components.csv"
"$bin" nonlinear,quartic,pair 768 256 8 1 47 >"$out/raw-repairs.csv"
python3 -B "$lab/tail_report.py" "$out"
