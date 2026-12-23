#!/usr/bin/env bash
# Starts a local committee of four validators in ./localnet, in the background.
# Build first: cargo build --release -p axion-follow --bin axion
#
# FUNDED  the account the chain starts with a balance for
# AXION   the axion binary, absolute or relative to the checkout
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# The first development account of Hardhat and Anvil. Its private key is public.
funded=${FUNDED:-0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266}
[[ $funded =~ ^0x[0-9a-fA-F]{40}$ ]] || { echo "invalid FUNDED address: $funded (expected 0x + 40 hex chars)" >&2; exit 1; }
axion=${AXION:-target/release/axion}
case $axion in /*) ;; *) axion=$PWD/$axion ;; esac
[ -x "$axion" ] || { echo "no binary at $axion: run cargo build --release -p axion-follow --bin axion" >&2; exit 1; }
[ ! -e localnet ] || { echo "localnet already exists: stop its validators and remove it first" >&2; exit 1; }

# Private keys are readable only by you.
umask 077
mkdir localnet
cd localnet

validators_json=
peers_toml=
for i in 0 1 2 3; do
  "$axion" key gen --scheme ed25519 --out "validator$i.pem" >/dev/null
  "$axion" key gen --scheme ed25519 --out "node$i.pem" >/dev/null
  vpub=$("$axion" key pubkey "validator$i.pem")
  npub=$("$axion" key pubkey "node$i.pem")
  validators_json="$validators_json${validators_json:+,}{\"validator_key\":\"0x$vpub\"}"
  peers_toml="${peers_toml}[[p2p.peers]]
validator_key = \"$vpub\"
node_key = \"$npub\"
address = \"127.0.0.1:2700$i\"

"
done

cat > genesis.json <<EOF
{
  "version": 1,
  "chain_id": "axion-localnet",
  "evm_chain_id": 713714,
  "genesis_time": "2026-01-01T00:00:00Z",
  "initial_height": 1,
  "block_gas_limit": 35000000,
  "epoch": { "max_gas": 35000000 },
  "validators": [$validators_json],
  "evm_alloc": { "$funded": { "balance": "0x1000000000000000000000000" } }
}
EOF
printf '%s' "$peers_toml" > axion.toml
# The Docker image runs as another user and reads these two files.
chmod 644 genesis.json axion.toml

pids=()
for i in 0 1 2 3; do
  "$axion" --config axion.toml node --role validator \
    --genesis genesis.json --data "data$i" \
    --node-key "node$i.pem" --validator-key "validator$i.pem" \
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
