#!/usr/bin/env bash
# Run from the repository root with LOADS set to the signed fixture directory.
set -euo pipefail
out=${1:-target/feedback-results}
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
"$bin" g-128-100-100,l-128-100-100,f-128-100-100,g-620-100-100,l-620-100-100,f-620-100-100,g-3076-100-100,f-3076-100-100 128 128 8 4 0,1,2,14 > "$out/split.csv"
"$bin" loghash,statehash,nonlinear,quartic 2000 2000 8 8 0,1,2,14 > "$out/hash.csv"
"$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/clob-shared" 20000 2000 8 4 1,12,13,15 > "$out/official.csv"
"$bin" "$LOADS/mix-clob,$LOADS/mix-erc20,$LOADS/erc20-switch" 20000 500 8 4 1,12,13,15 > "$out/mixed.csv"
"$bin" nonlinear,loghash,statehash,quartic 2000 2000 8 4 1,12,13,14 > "$out/cold.csv"
"$bin" family,drift 20000 500 8 4 1,12,13,14 > "$out/family.csv"
"$bin" g-128-0-0,g-128-25-100,g-128-50-100,g-128-100-100,f-128-50-100,f-128-100-100,g-620-100-100,f-620-100-100 128 128 8 4 1,12,13,14 > "$out/predict.csv"
"$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob" 20000 2000 8 8 1,13,17,12 > "$out/stock-aa.csv"
"$bin" "$LOADS/mix-clob,$LOADS/mix-erc20,$LOADS/erc20-switch" 20000 500 8 8 1,13,17,12 > "$out/mixed-aa.csv"
CHECK_OUTPUT=1 "$bin" g-128-100-100,l-128-100-100,f-128-100-100,g-128-50-50,f-128-25-100,loghash,statehash,additive,branch,cross,pair,sparse,quartic 256 128 8 1 13,14,15 > "$out/check.csv"
CHECK_OUTPUT=1 "$bin" loghash,l-16-100-100 4300 4300 8 1 13,14 > "$out/windows.csv"
CHECK_OUTPUT=1 "$bin" "$LOADS/transfer,$LOADS/erc20-transfer,$LOADS/clob,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/clob-shared,$LOADS/mix-clob,$LOADS/mix-erc20,$LOADS/erc20-switch" 20000 500 8 1 13 > "$out/fixtures.csv"
"$bin" g-3076-100-100,f-3076-100-100 128 128 8 4 0,1,13,14 > "$out/large.csv"
python3 -B crates/axion-giga/examples/frontier/blend.py "$LOADS" "$out"
"$bin" "$out/blend-clob,$out/blend-erc20" 20000 500 8 4 1,17,12,13 > "$out/blend.csv"
CHECK_OUTPUT=1 "$bin" "$out/blend-clob,$out/blend-erc20" 20000 500 8 1 13 > "$out/check-blend.csv"
hold="$out/holdout"
python3 -B crates/axion-giga/examples/frontier/blend.py "$LOADS" "$hold" --holdout
"$bin" "$hold/blend-clob,$hold/blend-erc20" 20000 500 8 8 1,17,13,16 > "$hold/test.csv"
CHECK_OUTPUT=1 "$bin" "$hold/blend-clob,$hold/blend-erc20" 20000 500 8 1 16 > "$hold/check.csv"
