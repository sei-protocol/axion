#!/usr/bin/env bash
# Differential conformance run.
#
#   REFERENCE_URL   reference node JSON-RPC endpoint (default http://127.0.0.1:8545); Phase 0 is skipped if unset/unreachable
#   SPECS_DIR       checkout of the specs repository (default ../specs); Phase 1 is skipped when missing
set -euo pipefail

cd "$(dirname "$0")/.."
REFERENCE_URL="${REFERENCE_URL:-http://127.0.0.1:8545}"
SPECS_DIR="${SPECS_DIR:-../specs}"
PROXY_PORT="${PROXY_PORT:-18545}"
NATIVE_PORT="${NATIVE_PORT:-18546}"

cargo build -q --workspace
SETH=target/debug/seth
CONF=target/debug/seth-conformance
pids=()
cleanup() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_for() { for _ in $(seq 1 50); do curl -sf -o /dev/null -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "$1" && return 0; sleep 0.1; done; echo "timeout waiting for $1" >&2; return 1; }

if curl -sf -o /dev/null -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "$REFERENCE_URL"; then
  echo "== Phase 0: proxy mode vs $REFERENCE_URL"
  "$SETH" --listen "127.0.0.1:$PROXY_PORT" --upstream "$REFERENCE_URL" >/dev/null 2>&1 &
  pids+=($!)
  wait_for "http://127.0.0.1:$PROXY_PORT"
  "$CONF" diff --requests crates/conformance/requests/phase0.jsonl --a "$REFERENCE_URL" --b "http://127.0.0.1:$PROXY_PORT"
else
  echo "== Phase 0 skipped: $REFERENCE_URL unreachable"
fi

FIXTURE="$SPECS_DIR/vectors/fixtures/chain-713715-h698.tar.gz"
if [ -f "$FIXTURE" ]; then
  echo "== Phase 1: golden corpus vs native seth on the fixture"
  tmp=$(mktemp -d)
  tar xzf "$FIXTURE" -C "$tmp"
  "$SETH" --listen "127.0.0.1:$NATIVE_PORT" --upstream "$REFERENCE_URL" --data-dir "$tmp" >/dev/null 2>&1 &
  pids+=($!)
  wait_for "http://127.0.0.1:$NATIVE_PORT"
  "$CONF" replay --corpus "$SPECS_DIR/vectors/rpc" --target "http://127.0.0.1:$NATIVE_PORT"
  SETH_SPECS_DIR="$(cd "$SPECS_DIR" && pwd)" cargo test -q -p seth-storage --test codec_vectors
  rm -rf "$tmp"
else
  echo "== Phase 1 skipped: $FIXTURE not found"
fi
