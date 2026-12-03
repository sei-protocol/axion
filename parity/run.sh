#!/usr/bin/env bash
# Runs the same blocks through sei-chain's giga/evmonly executor and Seth, and
# prints every field where they differ.
#
# Usage: parity/run.sh <sei-chain checkout> [seed] [count]
# With SPECS_DIR set, the specs execution vectors are included.
set -euo pipefail

sei_chain=$(cd "$1" && pwd)
seed=${2:-1}
count=${3:-500}
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/target/parity
mkdir -p "$out"

# The runner is built inside the checkout so it uses sei-chain's own go.mod,
# under sei-tendermint/internal so it can build the custom precompiles as a
# node does.
pkg=./sei-tendermint/internal/_seth_parity
runner=$sei_chain/$pkg
rm -rf "$runner"
cp -r "$root/parity/sei-chain" "$runner"
trap 'rm -rf "$runner"' EXIT

args=(-ref "$(git -C "$sei_chain" rev-parse HEAD)" -seed "$seed" -count "$count" -out "$out/sei-chain.json")
if [[ -n ${SPECS_DIR:-} ]]; then
	args+=(-vectors "$SPECS_DIR/vectors/03-evm-only-execution.json")
fi
(cd "$sei_chain" && go run "$pkg" "${args[@]}")
# sei-chain may not have the staking API that the staking calls use yet. Only
# that API being missing skips them; any other build failure fails the run.
staking_calls=1
if ! probe=$(cd "$sei_chain" && go build -o /dev/null "$pkg/stakingapi" 2>&1); then
	if [[ $probe != *"has no field or method ClosingEpoch"* ]]; then
		echo "$probe" >&2
		exit 1
	fi
	staking_calls=0
	if [[ -n ${GITHUB_ACTIONS:-} ]]; then
		echo "::notice title=Staking calls skipped::this sei-chain has no BlockContext.ClosingEpoch"
	fi
fi
if ((staking_calls)); then
	(cd "$sei_chain" && go run "$pkg/stakingcalls" -seed "$seed" -count "$count" >"$out/staking-calls.json")
fi
{
	echo "seed $seed, count $count"
	status=0
	for engine in sequential block-stm; do
		echo "engine $engine"
		cargo run -q --release -p seth-parity -- "$out/sei-chain.json" "$engine" || status=1
	done
	echo "staking calls and EndBlock"
	if ((staking_calls)); then
		STAKING_CALLS=$out/staking-calls.json cargo test -q --release -p seth-gov --test staking calls_match_sei_chain 2>&1 || status=1
	else
		echo "skipped: this sei-chain has no BlockContext.ClosingEpoch, which the staking calls need"
	fi
	exit $status
} | tee "$out/report.txt"
