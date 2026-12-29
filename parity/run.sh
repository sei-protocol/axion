#!/usr/bin/env bash
# Runs the same blocks through sei-chain's giga/evmonly executor and Axion, and
# prints every field where they differ.
#
# Usage: parity/run.sh <sei-chain checkout> [seed] [count]
# With SPECS_DIR set, the specs execution vectors are included.
set -euo pipefail

sei_chain=$(cd "$1" && pwd -P)
seed=${2:-1}
count=${3:-500}
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/target/parity
mkdir -p "$out"

# Compile as an internal package without writing to the sei-chain checkout.
pkg=./sei-tendermint/internal/_axion_parity
overlay=$(mktemp "$out/overlay.XXXXXXXX")
trap 'rm -f "$overlay"' EXIT
python3 - "$root/parity/sei-chain" "$sei_chain/$pkg" >"$overlay" <<'PY'
import json
import sys
from pathlib import Path

src, dst = map(Path, sys.argv[1:])
files = {str(dst / p.relative_to(src)): str(p) for p in src.rglob("*.go")}
json.dump({"Replace": files}, sys.stdout)
PY
go_args=(-mod=readonly -overlay "$overlay")
case ${SEI_CHAIN_PROFILE:-main} in
	main) ;;
	g2) go_args+=(-tags=g2) ;;
	*) echo "SEI_CHAIN_PROFILE must be main or g2" >&2; exit 2 ;;
esac

args=(-ref "$(git -C "$sei_chain" rev-parse HEAD)" -seed "$seed" -count "$count" -out "$out/sei-chain.json")
if [[ -n ${SPECS_DIR:-} ]]; then
	args+=(-vectors "$SPECS_DIR/vectors/03-evm-only-execution.json")
fi
(cd "$sei_chain" && go run "${go_args[@]}" "$pkg" "${args[@]}")
(cd "$sei_chain" && go run "${go_args[@]}" "$pkg/stakingcalls" -seed "$seed" -count "$count" >"$out/staking-calls.json")
(cd "$sei_chain" && go run "${go_args[@]}" "$pkg/budparity" -seed "$seed" -count "$count" >"$out/bud-parity.json")
{
	echo "seed $seed, count $count, profile ${SEI_CHAIN_PROFILE:-main}"
	status=0
	for engine in sequential block-stm evm2-block-stm; do
		echo "engine $engine"
		cargo run -q --release -p axion-parity -- "$out/sei-chain.json" "$engine" || status=1
	done
	echo "staking calls and EndBlock"
	STAKING_CALLS=$out/staking-calls.json cargo test -q --release -p axion-gov --test staking calls_match_sei_chain 2>&1 || status=1
	echo "BUD hashes, proofs, and state proofs"
	BUD_PARITY=$out/bud-parity.json cargo test -q --release -p axion-bud --test parity bud_matches_sei_chain -- --ignored 2>&1 || status=1
	exit $status
} | tee "$out/report.txt"
