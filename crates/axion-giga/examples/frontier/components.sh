#!/usr/bin/env bash
# Run from the repository root after generating the signed fixtures.
set -euo pipefail
out=${1:-target/component-results}
lab=crates/axion-giga/examples/frontier
mkdir -p "$out"
python3 -B "$lab/blend.py" "$LOADS" "$out/fresh" --holdout
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
"$bin" c-hot-128-1-7,c-hot-128-2-7,c-hot-128-4-7,c-hot-128-8-7,c-skew-128-4-7,c-out-128-4-7,c-cold-128-4-7,c-mix-128-4-7,c-bridge-128-4-7 512 512 8 4 1,17,13,18 > "$out/synthetic.csv"
"$bin" "$LOADS/clob-2,$LOADS/clob-4,$LOADS/clob-8" 20000 500 8 4 1,17,13,18 > "$out/markets.csv"
"$bin" "$out/fresh/blend-clob,$out/fresh/blend-erc20" 20000 500 8 4 1,17,13,18 > "$out/holdout.csv"
"$bin" c-hot-96-1-537,c-hot-96-4-537,c-hot-96-8-537,c-mix-96-4-537,c-bridge-96-4-537 256 256 8 8 1,17,13,20 > "$out/retest.csv"
"$bin" "$LOADS/clob-2,$LOADS/clob-4,$LOADS/clob-8" 20000 500 8 4 1,13,18,20 > "$out/learned.csv"
"$bin" c-hot-96-4-865,c-bridge-96-4-865,c-mix-96-4-865 256 256 8 4 0,1,19,20 > "$out/blind.csv"
"$bin" "$LOADS/transfer,$LOADS/clob,$LOADS/erc20-transfer" 20000 2000 8 4 1,17,13,20 > "$out/stock.csv"
"$bin" "$LOADS/clob-8" 20000 500 8 4 1,18,21,20 > "$out/isolate.csv"
python3 -B "$lab/component_report.py" "$out"/{synthetic,markets,holdout,retest,learned,blind,stock,isolate}.csv

# Additional comparisons of raw output bytes. Exclude from timings.
export CHECK_OUTPUT=1
"$bin" c-hot-16-1-7,c-hot-16-2-7,c-hot-16-4-7,c-hot-16-8-7,c-skew-16-4-7,c-out-16-4-7,c-cold-16-4-7,c-mix-16-4-7,c-bridge-16-4-7 256 256 8 1 18,19,20,21 > "$out/raw.csv"
"$bin" c-hot-8-4-99,c-mix-8-4-99 4300 4300 8 1 20 > "$out/windows.csv"
"$bin" "$LOADS/clob-2,$LOADS/clob-4,$LOADS/clob-8,$out/fresh/blend-clob,$out/fresh/blend-erc20,$LOADS/transfer,$LOADS/clob,$LOADS/erc20-transfer" 20000 500 8 1 20 > "$out/fixtures.csv"
