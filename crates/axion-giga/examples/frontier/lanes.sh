#!/usr/bin/env bash
# Run from the repository root with LOADS set to the generated fixture root.
set -euo pipefail
out=${1:-target/lane-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing the signed order and token fixtures}"
for f in flow-cross flow-shift erc20-disjoint clob-4; do
    test -f "$LOADS/$f/txs.bin" && test -f "$LOADS/$f/genesis.txt" || {
        echo "Missing fixture $f" >&2
        exit 1
    }
done
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
wide=c-second-12-4-537,c-joint-12-4-99,c-second-12-4-6341
"$bin" "$wide" 4352 4352 8 12 1,17,22,26 > "$out/repeat.csv"
"$bin" "$wide" 4352 4352 8 8 1,26,29,31 > "$out/wide.csv"
"$bin" c-burst-32-4-537,c-blend-32-4-537,c-switch-32-4-537,c-random-32-4-537 3072 256 8 4 1,26,29,30 > "$out/shapes.csv"
"$bin" "$wide" 4352 4352 8 8 1,17,26,32 > "$out/accounts.csv"
"$bin" "$LOADS/flow-cross,$LOADS/flow-shift" 20000 500 8 4 1,17,26,32 > "$out/orders.csv"
"$bin" c-burst-32-4-1237,c-blend-32-4-1237,c-switch-32-4-1237,c-random-32-4-1237 3072 256 8 4 1,17,26,32 > "$out/changes.csv"
python3 -B "$lab/lane_report.py" "$out"/{repeat,wide,shapes,accounts,orders,changes}.csv

# Run the additional serial interpreter outside performance measurements.
export CHECK_OUTPUT=1
"$bin" c-burst-12-4-199,c-blend-12-4-199,c-switch-12-4-199,c-random-12-4-199 3072 256 8 1 29,30,31,32 > "$out/raw-small.csv"
"$bin" c-burst-12-4-199,c-blend-12-4-199,c-joint-12-4-99,c-second-12-4-537 4352 4352 8 1 29,30,31,32 > "$out/raw-wide.csv"
"$bin" "$LOADS/flow-cross,$LOADS/flow-shift,$LOADS/erc20-disjoint,$LOADS/clob-4" 20000 500 8 1 32 > "$out/raw-orders.csv"
python3 -B "$lab/lane_report.py" --check "$out"/{raw-small,raw-wide,raw-orders}.csv
