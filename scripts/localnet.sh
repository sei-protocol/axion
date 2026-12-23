#!/usr/bin/env bash
# Starts a local committee of four validators in ./localnet, in the background.
# Build first: cargo build --release -p axion-follow
#
# FUNDED  the account the chain starts with a balance for
# AXION   the axion-follow binary, absolute or relative to the checkout
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# The first development account of Hardhat and Anvil. Its private key is public.
funded=${FUNDED:-0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266}
[[ $funded =~ ^0x[0-9a-fA-F]{40}$ ]] || { echo "invalid FUNDED address: $funded (expected 0x + 40 hex chars)" >&2; exit 1; }
axion=${AXION:-target/release/axion-follow}
case $axion in /*) ;; *) axion=$PWD/$axion ;; esac
[ -x "$axion" ] || { echo "no binary at $axion: run cargo build --release -p axion-follow" >&2; exit 1; }
[ ! -e localnet ] || { echo "localnet already exists: stop its validators and remove it first" >&2; exit 1; }

# Private keys are readable only by you.
umask 077
mkdir localnet
cd localnet

# Writes a key in the file format sei-tendermint uses.
key() {
  local priv pub
  openssl genpkey -algorithm ed25519 -outform DER -out "$1.der"
  openssl pkey -inform DER -in "$1.der" -pubout -outform DER | tail -c 32 > "$1.pub"
  priv=$({ tail -c 32 "$1.der"; cat "$1.pub"; } | openssl base64 -A)
  pub=$(openssl base64 -A < "$1.pub")
  printf '{"priv_key":{"type":"tendermint/PrivKeyEd25519","value":"%s"},"pub_key":{"type":"tendermint/PubKeyEd25519","value":"%s"}}\n' "$priv" "$pub" > "$1.json"
}
hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }

validators=
for i in 0 1 2 3; do
  key "validator$i"
  key "node$i"
  validators="$validators${validators:+,}{\"validator_key\":\"validator:ed25519:public:$(hex "validator$i.pub")\",\"node_key\":\"node:ed25519:public:$(hex "node$i.pub")\",\"address\":\"127.0.0.1:2700$i\"}"
done
echo "{\"evm_chain_id\":713714,\"evm_alloc\":{\"$funded\":\"0x1000000000000000000000000\"},\"validators\":[$validators]}" > autobahn.json
echo '{"genesis_time":"2026-01-01T00:00:00Z","consensus_params":{"block":{"max_gas":"35000000","max_gas_wanted":"35000000"}}}' > genesis.json
# The Docker image runs as another user and reads these two files.
chmod 644 autobahn.json genesis.json

pids=()
for i in 0 1 2 3; do
  "$axion" autobahn.json --genesis genesis.json --data "data$i" \
    --node-key "node$i.json" --validator-key "validator$i.json" \
    --validator-listen "127.0.0.1:2700$i" --validator-addr "127.0.0.1:2700$i" \
    --evm-rpc "http://127.0.0.1:855$i" --rpc "127.0.0.1:855$i" --metrics "127.0.0.1:946$i" > "validator$i.log" 2>&1 &
  pids+=("$!")
  echo "$!" >> validators.pid
done
sleep 0.5
for pid in "${pids[@]}"; do
  if ! kill -0 "$pid" 2>/dev/null; then
    kill "${pids[@]}" 2>/dev/null || true
    echo "a validator exited on startup; check localnet/validator*.log" >&2
    exit 1
  fi
done
echo "Started four validators. JSON-RPC: http://127.0.0.1:8550. Logs: localnet/validator*.log"
