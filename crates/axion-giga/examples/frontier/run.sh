#!/usr/bin/env bash
# Run from the repository root with LOADS set to the directory of signed fixtures.
set -euo pipefail
out=${1:-frontier-results}
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
"$bin" scan 1 1 8 > "$out/scan.csv"
cases=$(python3 -c 'print(",".join("g-%d-%d-%d"%(ops,h,a) for ops in (0,16,128,620,3076) for h in (0,25,50,75,100) for a in ((0,) if ops==0 or h==0 else (0,25,50,75,100))))')
"$bin" "$cases" 128 128 8 4 1,2 > "$out/grid.csv"
"$bin" nonlinear,repeat,additive,quartic 2000 2000 8 5 1,2,8,9,10 > "$out/ablate.csv"
"$bin" pair,sparse,invariant,branch,cross 2000 2000 8 4 1,2,9 > "$out/algebra.csv"
"$bin" nonlinear,family 20000 500 8 4 1,2,3,4,5 > "$out/learn.csv"
"$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/clob-shared" 20000 2000 8 4 1,2,3,4 > "$out/official.csv"
"$bin" "$LOADS/erc20-switch,$LOADS/mix-erc20,$LOADS/mix-clob" 20000 500 8 5 1,3,4,5,6 > "$out/mixed.csv"
CHECK_OUTPUT=1 "$bin" nonlinear,repeat,quartic,additive,pair,sparse,invariant,branch,cross,g-16-100-50,g-16-100-100,g-128-75-25 256 128 8 1 1,2,7,8,9,10,11 > "$out/check.csv"
CHECK_OUTPUT=1 "$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/clob-shared,$LOADS/erc20-switch,$LOADS/mix-erc20,$LOADS/mix-clob" 20000 500 8 1 2 > "$out/check-fixtures.csv"

CHECK_OUTPUT=1 "$bin" g-3076-100-100,g-3076-50-25 128 128 8 1 2 > "$out/check-exp.csv"
CHECK_OUTPUT=1 "$bin" drift 20000 500 8 1 12 > "$out/check-drift.csv"
"$bin" family,drift 20000 500 8 6 1,3,12 > "$out/transfer.csv"
"$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob" 20000 2000 8 6 1,4,12 > "$out/stock.csv"
"$bin" "$LOADS/erc20-switch,$LOADS/mix-erc20,$LOADS/mix-clob" 20000 500 8 6 1,4,12 > "$out/shift.csv"
