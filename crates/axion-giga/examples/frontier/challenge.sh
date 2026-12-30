#!/usr/bin/env bash
# Run from the workspace root. Set LOADS to add the signed CLOB control.
set -euo pipefail
out=${1:-target/challenge-results}
lab=crates/axion-giga/examples/frontier
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
for tag in challenge repeat guard; do
    case "$tag" in
        challenge) seeds=({10201..10216}); k=8; arms=1,38,42,43 ;;
        repeat)    seeds=({11301..11316}); k=4; arms=1,38,42,43 ;;
        guard)     seeds=({12501..12516}); k=8; arms=38,44 ;;
    esac
    names=
    for i in "${seeds[@]}"; do
        if ((i % 2)); then order="decoy depth"; else order="depth decoy"; fi
        for profile in $order; do names+="c-$profile-64-$k-$i,"; done
    done
    "$bin" "${names%,}" 256 256 8 4 "$arms" >"$out/$tag.csv"
done
"$bin" c-flip-64-8-2143,c-flip-64-4-3851,c-flip-64-8-15311,c-flip-64-4-4708 2048 256 8 4 38,44 >"$out/flip.csv"
extra=()
if [[ -n ${LOADS:-} ]]; then
    "$bin" "$LOADS/flow-holdout" 16000 500 8 4 38,44 >"$out/orders.csv"
    CHECK_OUTPUT=1 "$bin" "$LOADS/flow-holdout" 16000 500 8 1 43,44 >"$out/raw-orders.csv"
    extra+=(--orders)
fi
"$bin" c-switch-64-8-5491,c-blend-64-8-5491,c-decoy-64-8-5491,c-depth-64-8-5491 3072 256 8 4 1,38,44,17 >"$out/broad.csv"
names=$(printf 'c-flip-64-4-%s,c-flip-64-8-%s,c-flip-64-16-%s,' {15351..15362})
"$bin" "${names%,}" 1024 256 8 4 38,44 >"$out/transition.csv"
"$bin" c-switch-64-8-5491,c-blend-64-8-5491,c-decoy-64-8-5491,c-depth-64-8-5491 3072 256 8 4 44,38 >"$out/paired-broad.csv"
export CHECK_OUTPUT=1
"$bin" "${names%,}" 1024 256 8 1 44 >"$out/raw-transition.csv"
"$bin" c-flip-64-8-1457,c-switch-64-8-9961,c-blend-64-8-9961,c-decoy-64-8-5491,c-depth-64-8-5491 2048 256 8 1 43,44 >"$out/raw.csv"
"$bin" nonlinear,quartic,pair 768 256 8 1 43,44 >"$out/raw-repairs.csv"
python3 -B "$lab/challenge_report.py" "$out" "${extra[@]}"
