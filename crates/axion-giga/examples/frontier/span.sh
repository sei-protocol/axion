#!/usr/bin/env bash
# Paired scheduling experiments on the existing Rust Giga harness.
set -euo pipefail
out=${1:-target/span-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing the signed order fixtures}"
test -f "$LOADS/flow-holdout/txs.bin"
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
matched=c-shallow-64-8-1457,c-spike-64-8-1457,c-level-64-8-1457,c-peak-64-8-1457
"$bin" "$matched" 3072 256 8 4 38,39,40,41 >"$out/pilot.csv"
"$bin" c-switch-64-8-5491,c-blend-64-8-5491,c-decoy-64-8-5491,c-depth-64-8-5491 3072 256 8 4 38,39,40,41 >"$out/phases.csv"

# Separate model per cold seed. The two stock instances rotate independently.
for tag in cold confirm; do
    if [[ $tag == cold ]]; then seeds=({7930..7961}); else seeds=({9317..9348}); fi
    names=$(printf 'c-level-64-8-%s,c-peak-64-8-%s,c-shallow-64-8-%s,c-spike-64-8-%s,' "${seeds[@]}")
    "$bin" "${names%,}" 256 256 8 4 1,38,42,17 >"$out/$tag.csv"
done
for tag in warm confirm-warm; do
    if [[ $tag == warm ]]; then seed=5610; else seed=9961; fi
    names=$(printf "c-%s-64-8-$seed," level peak shallow spike switch joint)
    "$bin" "${names%,}" 2048 256 8 4 38,42 >"$out/$tag.csv"
done
"$bin" "$LOADS/flow-holdout" 16000 500 8 4 38,42 >"$out/orders.csv"

export CHECK_OUTPUT=1
"$bin" "$matched,c-switch-64-8-9961,c-joint-64-8-9961,c-decoy-64-8-5491,c-depth-64-8-5491" 2048 256 8 1 40,41,42 >"$out/raw.csv"
"$bin" "$LOADS/flow-holdout" 16000 500 8 1 42 >"$out/raw-orders.csv"
"$bin" nonlinear,quartic,pair 768 256 8 1 42 >"$out/raw-repairs.csv"
python3 -B "$lab/span_report.py" "$out"
