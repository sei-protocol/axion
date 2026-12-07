# Seth

**Status: highly experimental.** Seth is a work in progress. Do not use it to run a production node. Its flags, files and APIs will change.

Seth is an EVM-only Sei client in Rust for the Giga node protocol. It runs as a follower or as a validator: it takes part in Autobahn consensus, executes EVM transactions, keeps state in FlatKV with a lattice hash, and serves Ethereum JSON-RPC. Seth is written from the [specification](https://github.com/sei-protocol/specs), not from [sei-chain](https://github.com/sei-protocol/sei-chain). The specification's vectors are its conformance tests, and [`parity/`](parity/README.md) compares its execution with sei-chain.

To follow giga-testnet-0, Seth runs a compatibility mode that differs from the specification where sei-chain does. [`crates/seth-giga/src/lib.rs`](crates/seth-giga/src/lib.rs) lists each deviation. [docs/PLAN.md](docs/PLAN.md) lists what is done and what is open.

## Quick start

You need a stable Rust toolchain, 1.100 or newer.

```sh
cargo build --release -p seth-follow
```

The binary is `target/release/seth-follow`. Run it with no arguments to print an error and the usage text with every flag.

### Run a local validator network

This makes a committee of four validators on one machine. It needs OpenSSL 3 and `xxd` to make the keys, in the sei-tendermint `priv_validator_key.json` format.

```sh
mkdir localnet && cd localnet
key() {
  openssl genpkey -algorithm ed25519 -outform DER -out "$1.der"
  openssl pkey -inform DER -in "$1.der" -pubout -outform DER | tail -c 32 > "$1.pub"
  priv=$({ tail -c 32 "$1.der"; cat "$1.pub"; } | openssl base64 -A)
  pub=$(openssl base64 -A < "$1.pub")
  printf '{"priv_key":{"type":"tendermint/PrivKeyEd25519","value":"%s"},"pub_key":{"type":"tendermint/PubKeyEd25519","value":"%s"}}\n' "$priv" "$pub" > "$1.json"
}
validators=
for i in 0 1 2 3; do
  key "validator$i"
  key "node$i"
  validators="$validators${validators:+,}{\"validator_key\":\"validator:ed25519:public:$(xxd -p -c 32 validator$i.pub)\",\"node_key\":\"node:ed25519:public:$(xxd -p -c 32 node$i.pub)\",\"address\":\"127.0.0.1:2700$i\"}"
done
echo "{\"evm_chain_id\":713714,\"validators\":[$validators]}" > autobahn.json
echo '{"genesis_time":"2026-01-01T00:00:00Z","consensus_params":{"block":{"max_gas":"35000000","max_gas_wanted":"35000000"}}}' > genesis.json

for i in 0 1 2 3; do
  ../target/release/seth-follow autobahn.json --genesis genesis.json --data "data$i" \
    --node-key "node$i.json" --validator-key "validator$i.json" \
    --validator-listen "127.0.0.1:2700$i" --validator-addr "127.0.0.1:2700$i" \
    --evm-rpc "http://127.0.0.1:855$i" --rpc "127.0.0.1:855$i" --metrics "127.0.0.1:946$i" > "validator$i.log" 2>&1 &
done
```

Each validator logs `app hash matches the committee` as roads finalise. Validator 0 serves JSON-RPC on port 8550:

```sh
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:8550
```

To give accounts a balance at genesis, add `"evm_alloc": {"0x<address>": "0x<wei>"}` to `autobahn.json` before the first start. To stop the network, run `pkill -x seth-follow`.

### Follow a network

A follower syncs roads from the validators in `autobahn.json`, executes each one, and stops at the first app hash that differs from the one the committee signed. With the local network above running:

```sh
../target/release/seth-follow autobahn.json --genesis genesis.json --data follower \
  --rpc 127.0.0.1:8545 --metrics 127.0.0.1:9464
```

To follow a live Giga network, use that network's `autobahn.json` and genesis file. The Docker image builds `seth-follow` only:

```sh
docker build -t seth-follow .
docker run -v "$PWD/autobahn.json:/etc/seth/autobahn.json:ro" \
  -v "$PWD/genesis.json:/etc/seth/genesis.json:ro" -v seth-follow:/data \
  -p 9464:9464 seth-follow /etc/seth/autobahn.json --genesis /etc/seth/genesis.json \
  --data /data --metrics 0.0.0.0:9464
```

### Single-node devnet

`seth-node` is a smaller devnet with no consensus. It orders its mempool by SIP-6, executes each block with Block-STM, and appends each block to `blocks.jsonl` in its data directory. On restart it replays that log. It serves JSON-RPC over HTTP and WebSocket on `--rpc` (default `127.0.0.1:8545`) and `--ws` (default `127.0.0.1:8546`). State queries see only the head block.

```sh
cat > genesis.json <<'JSON'
{"chain_id": 713714, "gas_limit": 30000000, "alloc": [
  {"address": "0x1000000000000000000000000000000000000001", "balance": "1000000000000000000000"}
]}
JSON
cargo run --release -p seth-node -- --genesis genesis.json --data seth-data --block-time 500
```

## Architecture

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes the crates, threads, transaction flow and storage, and compares Seth with seid. In short:

1. A committee member admits transactions from `eth_sendRawTransaction` into its mempool and cuts them into lane blocks.
2. Autobahn consensus orders lane blocks into roads.
3. Each node orders each road by SIP-6, executes it on Block-STM, and computes the state hash (LtHash), receipts hash and AppHash.
4. Members sign the AppHash. A quorum of matching votes is the road's AppQC, and every node checks its own AppHash against it.

Execution engines and storage sit behind interfaces, so you can replace them. The engines are `Sequential` (revm), `Evm2Sequential` (evm2) and Block-STM, which runs on either interpreter and must give the same result as `Sequential`. `seth-follow` runs Block-STM on revm, or `Sequential` with `--sequential`. State is in redb by default, or in sharded append-only logs with `--store changelog`.

## Crates

| Area | Crates |
| --- | --- |
| Node binaries | `seth-follow` (follower and validator), `seth-node` (single-node devnet) |
| Consensus and network | `seth-validator`, `seth-p2p`, `seth-wal` |
| Execution | `seth-giga`, `seth-executor`, `seth-engine`, `seth-blockstm`, `seth-ordering`, `seth-evm-tx`, `seth-gov` |
| State | `seth-state-layout`, `seth-lthash` |
| RPC | `seth-rpc` |
| Shared | `seth-crypto`, `seth-types` |
| Tests | `seth-conformance`, `parity/seth`, `parity/giga`, `parity/sei-chain` (Go), `fuzz/` (separate workspace) |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#crates) gives the role of each crate.

## Configuration

`seth-follow` takes its settings from flags and two files:

- `autobahn.json` (first argument): the genesis committee, `evm_chain_id` (required) and, optionally, `evm_alloc`.
- `--genesis FILE`: the network's CometBFT genesis file, read as sei-tendermint reads it. It gives the genesis time, the block gas limits and the `autobahn` parameters below.

### Flags

| Flag | Default | Effect |
| --- | --- | --- |
| `--data DIR` | none | Keeps the node key, state and history across restarts. Without it, state is in memory only. |
| `--peer host:port` | validators in `autobahn.json` | The validator to sync from. |
| `--rpc host:port` | off | Serves Ethereum JSON-RPC over HTTP and WebSocket. |
| `--forward URL` | off | Sends `eth_sendRawTransaction` on to that JSON-RPC server. |
| `--metrics host:port` | off | Serves Prometheus metrics and health probes. |
| `--role validator\|rpc\|archive` | none | Checks that the flags fit the role and sets its history. Needs `--data`. |
| `--history ROADS\|all\|none` | 4,320,000 roads | Block history to keep. A validator role keeps 1,024. |
| `--store redb\|changelog` | `redb` | State backend. |
| `--snapshots DIR` | off | Writes a state snapshot every `--snapshot-every` roads (10,000). Needs `--data` and `--store redb`. |
| `--import DUMP --app-hash HEX`, `--restore SNAPSHOT` | off | Starts from a sei-chain FlatKV dump or state sync snapshot. |
| `--receipts-mib N` | 256 | Memory for cached `eth_getBlockReceipts` answers. |
| `--min-free-gib N` | 10 | Warns at startup when the `--data` volume has less free space. 0 turns it off. |
| `--node-key FILE` | `DIR/node_key` | Node key in sei-tendermint `node_key.json` format. |
| `--sequential` | off | Executes on `Sequential` instead of Block-STM. |
| `--cpu-profile` | off | Serves CPU profiles on the metrics port to loopback callers. |

Validator flags. `--validator-key` makes the node a committee member and needs `--data`, `--validator-listen`, `--validator-addr`, `--evm-rpc` and `--genesis`.

| Flag | Default | Effect |
| --- | --- | --- |
| `--validator-key FILE` | none | Validator key in sei-tendermint `priv_validator_key.json` format. |
| `--validator-listen host:port` | none | Where other members connect. |
| `--validator-addr host:port` | none | The address it advertises to other members. |
| `--evm-rpc URL` | none | The EVM RPC URL it advertises to other members. |
| `--tick-ms MS` | 50 | How often it tries to make a lane block and to propose. |
| `--mempool-txs N` | 10,000 | Mempool size. |
| `--served-mib N`, `--served-roads N`, `--served-disk-gib N` | 4096, 65,536, 32 | Finalised roads it keeps to serve nodes outside the committee. |

Upgrade flags (`--upgrades`, `--unsafe-skip-upgrades`, `--giga-test-upgrades`) and `--first-road` are in the usage text. The usage text is the full list.

### Genesis parameters

| Field in `--genesis` | Default | Effect |
| --- | --- | --- |
| `autobahn.view_timeout` | 1.5 s | How long a view runs before members vote to end it. |
| `autobahn.min_road_block_interval` | 200 ms | Least time between roads a member takes part in, after the first five. 0 is no limit. |
| `autobahn.lane_vote_routing` | `"all"` | `"owner"` sends each lane vote to the lane owner only. Every validator must support it; seid does not today. |

[`autobahn_params.rs`](crates/seth-giga/src/autobahn_params.rs) lists every `autobahn` field that Seth reads.

### Environment variables

| Variable | Effect |
| --- | --- |
| `SETH_CPUS` | CPU budget that sizes every thread pool. Set it in containers that have a CPU request but no limit. See [Threads](docs/ARCHITECTURE.md#threads). |
| `TOKIO_WORKER_THREADS`, `RAYON_NUM_THREADS`, `SETH_SEAL_THREADS`, `SETH_RECOVER_THREADS` | Override the size of one pool. |
| `SETH_TRANSPORT=tls` | Carries peer connections over TLS 1.3 instead of the SecretConnection that sei-chain uses. Every node of a network must set it, so it works only on a network of Seth nodes. It uses post-quantum algorithms only (ML-KEM-1024, ML-DSA-87); it is experimental and off by default. |
| `RUST_LOG` | Log filter. The default is `info` for Seth and `warn` for other crates. |
| `GIT_SHA` | Build time only. The commit that the `seth_follow_build_info` metric reports. |

## Metrics and observability

`--metrics host:port` serves:

- `/metrics`: Prometheus metrics. `seth_follow_*` covers sync, execution, storage, RPC and per-pool CPU (`seth_follow_thread_cpu_seconds_total`). A committee member adds `seth_validator_*`: consensus, lanes and peers.
- `/healthz`: `ok` while the process runs.
- `/readyz`: `ready` while the node is in sync, else `503 syncing`.
- `/debug/pprof/profile?seconds=N`: a CPU profile, with `--cpu-profile`, to loopback callers only.

`seth_follow_latency_seconds` records the histogram that seid exports for the Giga execution-finality SLO. Logs go to stdout.

## Testing

The conformance tests read the specification's vectors. Check out [sei-protocol/specs](https://github.com/sei-protocol/specs) at the commit that `.github/workflows/ci.yml` pins, and give its absolute path in `SPECS_DIR`:

```sh
SPECS_DIR=$PWD/../specs cargo test --workspace
SPECS_DIR=$PWD/../specs scripts/conformance.sh       # the vectors only
```

CI also runs `cargo nextest run --workspace`, the ignored crash tests, `cargo deny`, and an aarch64 job. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

sei-chain parity runs the same blocks through Seth and sei-chain's `giga/evmonly` executor and prints every difference. It needs Go and a sei-chain checkout. It copies its runner into that checkout while it runs and removes it on exit. [parity/README.md](parity/README.md) also describes the giga-testnet-0 replay.

```sh
SPECS_DIR=$PWD/../specs parity/run.sh ../sei-chain
```

The fuzz targets are in `fuzz/`, which needs a nightly toolchain and `cargo-fuzz`:

```sh
cd fuzz && cargo +nightly fuzz run evm_tx_decode -- -max_total_time=30
```

## Benchmarks

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#measurements) has the method, hardware and results of each measurement. For example, the offline ceiling on 8 vCPU executed a median of 80,401 transfers a second with Block-STM ([Offline ceiling](docs/ARCHITECTURE.md#offline-ceiling)). On a 4-validator network on 64-vCPU Graviton nodes, Seth's validators included up to 206.8k transfer-noop transactions a second ([Limits](docs/ARCHITECTURE.md#limits)).

To run the offline ceiling, make inputs with [sei-load](https://github.com/sei-protocol/sei-load) and pass them to the `ceiling` example:

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out ceil/transfer   # in sei-load
cargo run --release -p seth-giga --example ceiling -- ceil/transfer 2000 8
```

The example's header comment lists its environment variables, such as `SEQUENTIAL`, `EVM2` and `EVM2_BLOCK_STM`.

## Contributing

Before you push, run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings` and the tests above. `fuzz/` is a separate workspace with its own `Cargo.lock`, so update that file too when you change a dependency.

## License

Apache-2.0, as set in [Cargo.toml](Cargo.toml).
