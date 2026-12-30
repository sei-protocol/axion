#!/usr/bin/env bash
# Run from the repository root with LOADS set to the signed fixture directory.
set -euo pipefail
out=${1:-target/routing-results}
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
"$bin" c-depth-64-8-5423,c-decoy-64-8-5423,c-single-64-8-5423 4096 256 8 4 1,37,38,39 > "$out/park.csv"
cold=$(printf 'c-blend-64-8-%s,' {8101..8116})
"$bin" "${cold%,}" 256 256 8 4 1,17,37,38 > "$out/first.csv"
"$bin" c-random-64-8-617,c-switch-64-8-617,c-blend-64-8-617 3072 256 8 4 1,26,38,39 > "$out/fresh.csv"
"$bin" nonlinear,quartic,pair,g-128-100-0,l-128-100-50,c-mix-96-4-9161 768 256 8 4 1,17,26,38 > "$out/repair.csv"
"$bin" "$LOADS/flow-holdout" 16000 500 8 4 1,17,32,38 > "$out/orders.csv"
old=$(printf 'c-blend-64-8-%s,' {5701..5716})
"$bin" "${old%,}" 256 256 8 4 1,17,35,38 > "$out/retest.csv"
export CHECK_OUTPUT=1
"$bin" "${old%,}" 256 256 8 1 38 > "$out/raw-retest.csv"
"$bin" c-depth-64-8-5423,c-decoy-64-8-5423,c-single-64-8-5423 4096 256 8 1 36,37,38,39 > "$out/raw-park.csv"
"$bin" "${cold%,}" 256 256 8 1 38,39 > "$out/raw-first.csv"
"$bin" c-random-64-8-617,c-switch-64-8-617,c-blend-64-8-617 3072 256 8 1 38,39 > "$out/raw-fresh.csv"
"$bin" nonlinear,quartic,pair,g-128-100-0,l-128-100-50,c-mix-96-4-9161 768 256 8 1 38,39 > "$out/raw-repair.csv"
"$bin" "$LOADS/flow-holdout,$LOADS/erc20-disjoint,$LOADS/clob-4" 20000 500 8 1 38 > "$out/raw-orders.csv"
python3 -B "$lab/routing_report.py" "$out"
