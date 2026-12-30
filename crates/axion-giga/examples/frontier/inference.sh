#!/usr/bin/env bash
# Run from the repository root with LOADS set to the output of flow.py.
set -euo pipefail
out=${1:-target/inference-results}
lab=crates/axion-giga/examples/frontier
: "${LOADS:?Set LOADS to the directory containing flow-cross and flow-shift}"
mkdir -p "$out"
cargo build --locked --release -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
export PAIRED=1
unset CHECK_OUTPUT
"$bin" c-first-48-4-7,c-second-48-4-7,c-switch-48-4-7,c-joint-48-4-7,c-random-48-4-7 3072 256 8 4 1,17,20,22 > "$out/initial.csv"
"$bin" "$LOADS/flow-cross,$LOADS/flow-shift" 20000 500 8 4 1,17,20,22 > "$out/flow.csv"
"$bin" c-switch-32-4-91,c-switch-32-8-537 3072 256 8 4 22,23,24,25 > "$out/phase.csv"
"$bin" c-second-32-8-537,c-switch-32-4-537,c-joint-32-8-537,c-random-32-4-537 3072 256 8 4 1,22,26,27 > "$out/holdout.csv"
"$bin" "$LOADS/flow-shift" 20000 500 8 4 1,22,26,28 > "$out/shift.csv"
"$bin" "$LOADS/flow-cross" 20000 500 8 4 1,17,22,26 > "$out/real.csv"
"$bin" c-joint-12-4-99,c-second-12-4-537 4352 4352 8 4 1,26 > "$out/long.csv"
"$bin" "$LOADS/flow-cross,$LOADS/flow-shift" 20000 500 8 4 1,26 > "$out/confirm.csv"
python3 -B "$lab/inference_report.py" "$out"/{initial,flow,phase,holdout,shift,real,long,confirm}.csv

# Raw outcomes use an extra serial execution. Exclude these from timings.
export CHECK_OUTPUT=1
"$bin" c-switch-12-4-199,c-joint-12-8-199,c-random-12-4-199 3072 256 8 1 22,23,24,25,26,27,28 > "$out/raw.csv"
"$bin" c-joint-12-4-99,c-second-12-4-537 2304 2304 8 1 26 > "$out/windowraw.csv"
"$bin" c-joint-12-4-99,c-second-12-4-537 4352 4352 8 1 26 > "$out/longraw.csv"
"$bin" "$LOADS/flow-cross,$LOADS/flow-shift" 20000 500 8 1 22,26,28 > "$out/fixtures.csv"
python3 -B "$lab/inference_report.py" --check "$out"/{raw,windowraw,longraw,fixtures}.csv
