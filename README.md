# Axion

**Status: highly experimental.** Axion is a work in progress. Do not use it to run a production node. Its flags, files and APIs will change.

Axion is a Sei client written in Rust. It runs the EVM-only Giga protocol, as a follower that checks the chain or as a validator that helps produce it. It takes part in Autobahn consensus, executes EVM transactions, keeps its state in FlatKV, and serves the Ethereum JSON-RPC API.

Axion is written from the [Sei specification](https://github.com/sei-protocol/specs), not from the [sei-chain source](https://github.com/sei-protocol/sei-chain). The specification's test vectors are Axion's conformance tests. A separate [parity harness](parity/README.md) runs the same blocks through Axion and sei-chain and reports every difference.

To follow a Giga network that sei-chain runs, Axion has a compatibility mode that copies sei-chain where sei-chain differs from the specification. The [list of deviations](crates/axion-giga/src/lib.rs) names each one. `axion-follow` no longer follows giga-testnet-0: that network started without an `evm_alloc` and gave every account with no state a balance of 2^200 wei, which Axion no longer does, so adding an `evm_alloc` does not make it followable. The [project plan](docs/PLAN.md) shows what is done and what is still open.

## Quick start

You need Rust 1.100 or newer. Build the node binary:

```sh
cargo build --release -p axion-follow
```

The binary is `target/release/axion-follow`. The same binary runs a follower and a validator. If you start it with no arguments, it prints an error and then the usage text, which lists every flag.

The default build is classical. It omits post-quantum (PQ) RPC methods and refuses a network with `pq_consensus`, `h_batch` or an initialized SIP-5 registry. For a PQ network, build every validator and follower with `cargo build --release -p axion-follow --features pq`.

The feature adds support, not activation. The registry controls account authorization, `h_batch` controls batching, and `pq_consensus` selects committee signatures and hybrid peer key agreement. Relay transactions remain unauthorized. The `axion-pqload` and `axion-pqscale` tools also require `--features pq`.

**Upgrading a PQ committee:** Use a fresh data directory and distribute the same configuration to all validators and followers. Old SHA2 roots and certificates are incompatible. Each validator needs a separate offline SLH-DSA-SHAKE-192f root. Set `pq_root_key` to its 48-byte public key in hex. Use `axion_p2p::hot::Cert::certify` offline and put the hex-encoded `Cert::encode` results in `pq_hot_cert` as an array. Certify every scheduled key and the SHAKE backup even when no switch is planned. Axion selects the highest valid serial per scheme. The node derives its hot keys from the validator seed, not from the offline root.

**Scheduling a switch:** Set `pq_consensus` to `mldsa44` (`0x01`), `mldsa65` (`0x08`), `mldsa87` (`0x09`) or `shake192f` (`0x0b`). For example, with `mldsa65` and `pq_consensus_schedule: [[5, "shake192f"]]`, votes, road proposals and certificates from epochs 0–4 keep using ML-DSA-65. Epoch 5 and later use SHAKE. Handshakes and signed lane blocks have no epoch and use the last scheduled scheme from startup. Schedules that use SHAKE support at most 40 validators.

List changes in increasing epoch order and never repeat a scheme. The schedule is fixed at startup and pinned to the data directory, not selected by governance or by a timeout. To generate a local test network with that switch, add `--consensus mldsa65 --fallback-epoch 5` to `axion-pqload net`.

### Run a local validator network

The script below starts a committee of four validators on your machine. First it makes a validator key and a node key for each member, in the key file format that sei-tendermint uses. Then it writes the committee file (`autobahn.json`) and a minimal genesis file, and starts the four validators in the background. The script runs in a subshell: it stops if a setup step fails, for example if `localnet` already exists, and its `umask 077` keeps the private keys readable only by you without changing your shell. The committee and genesis files stay readable by all, so the Docker image below can read them. You need OpenSSL 3 and `xxd`.

```sh
(
set -eo pipefail
umask 077
mkdir localnet
cd localnet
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
funded=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
echo "{\"evm_chain_id\":713714,\"evm_alloc\":{\"$funded\":\"0x1000000000000000000000000\"},\"validators\":[$validators]}" > autobahn.json
echo '{"genesis_time":"2026-01-01T00:00:00Z","consensus_params":{"block":{"max_gas":"35000000","max_gas_wanted":"35000000"}}}' > genesis.json
chmod 644 autobahn.json genesis.json

for i in 0 1 2 3; do
  ../target/release/axion-follow autobahn.json --genesis genesis.json --data "data$i" \
    --node-key "node$i.json" --validator-key "validator$i.json" \
    --validator-listen "127.0.0.1:2700$i" --validator-addr "127.0.0.1:2700$i" \
    --evm-rpc "http://127.0.0.1:855$i" --rpc "127.0.0.1:855$i" --metrics "127.0.0.1:946$i" > "validator$i.log" 2>&1 &
  echo $! >> validators.pid
done
)
```

When the network runs, each validator log shows `app hash matches the committee` as roads are finalised. Validator 0 serves JSON-RPC on port 8550, so you can ask it for the latest block number:

```sh
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:8550
```

`evm_alloc` in `autobahn.json` sets the balances the chain starts with, and every other account starts empty. A node refuses to start without one, or with one that funds no account. The script funds `funded`, the first development account of Hardhat and Anvil, whose private key is public; set it to an address of your own before the validators first start. To change the balances of a network that already runs, stop it and remove `localnet`, because a node refuses to resume a chain that started with another `evm_alloc`. To stop the four validators, run `kill $(cat localnet/validators.pid)`. To start again from nothing, stop them and remove `localnet`.

### Follow a network

A follower gets each road from the validators in `autobahn.json` and executes it. Then it compares its app hash with the one the committee signed, and it stops at the first difference. To follow the local network above, run this from the Axion checkout:

```sh
(cd localnet && ../target/release/axion-follow autobahn.json --genesis genesis.json --data follower \
  --rpc 127.0.0.1:8545 --metrics 127.0.0.1:9464)
```

To follow a live Giga network, use that network's `autobahn.json` and genesis file. You can also run the follower from the Docker image, which contains only `axion-follow`. Run both commands from the Axion checkout. `--network host` lets the container reach validators on the host's loopback address, and works on Linux only. Stop the follower above first, because both use port 9464.

```sh
docker build -t axion-follow .
docker run --network host -v "$PWD/localnet/autobahn.json:/etc/axion/autobahn.json:ro" \
  -v "$PWD/localnet/genesis.json:/etc/axion/genesis.json:ro" -v axion-follow:/data \
  axion-follow /etc/axion/autobahn.json --genesis /etc/axion/genesis.json \
  --data /data --metrics 127.0.0.1:9464
```

### Single-node devnet

`axion-node` is a smaller devnet for trying contracts and tools. It has one node and no consensus. Each block, it orders its mempool by SIP-6 and executes it with Block-STM. It writes each block to `blocks.jsonl` in its data directory and replays that file when it restarts. It serves JSON-RPC over HTTP and WebSocket on `--rpc` (default `127.0.0.1:8545`) and `--ws` (default `127.0.0.1:8546`). State queries see only the latest block. Run it from the Axion checkout. Stop the follower above first, because both use port 8545.

```sh
cat > devnet-genesis.json <<'JSON'
{"chain_id": 713714, "gas_limit": 30000000, "alloc": [
  {"address": "0x1000000000000000000000000000000000000001", "balance": "1000000000000000000000"}
]}
JSON
cargo run --release -p axion-node -- --genesis devnet-genesis.json --data devnet-data --block-time 500
```

## How Axion works

The [architecture overview](docs/ARCHITECTURE.md) explains the crates, threads, transaction flow and storage, and compares Axion with seid. It also records each benchmark with its method and hardware. In short, a transaction goes through four steps:

1. A validator accepts the transaction from `eth_sendRawTransaction`, keeps it in its mempool, and puts it in a lane block.
2. Autobahn consensus orders lane blocks into roads.
3. Every node orders the road's transactions by SIP-6, executes them with Block-STM, and computes the state hash, the receipts hash and the app hash.
4. Validators sign the app hash. A quorum of matching signatures is the road's AppQC. Every node checks its own app hash against the AppQC.

The execution engine and the state store are behind interfaces, so you can replace them. Axion has three engines: sequential revm, sequential evm2, and Block-STM, which runs on either interpreter. Block-STM must always give the same result as sequential revm. By default `axion-follow` uses Block-STM on revm, and `--sequential` selects sequential revm. State is kept in redb by default; `--store changelog` keeps it in sharded append-only logs and holds every row in memory, so it needs enough RAM for the whole state.

## Crates

| Crate | What it does |
| --- | --- |
| `axion-follow` | The thin node binary: `main`, CLI, startup, and committee validator wiring. |
| `axion-pipeline` | The road pipeline: peer road sync, bounded decoding, execution/sealing, AppQC checking, checkpointing, snapshots, state sync, RPC chain serving, and Prometheus metrics. |
| `axion-admission` | Transaction admission, sender-recovery caching, and mempool submission against published head state. |
| `axion-storage` | Durable state and block history storage behind `State`, `History`, and `Store` (redb, sharded changelog, FlatKV import, disk accounting). |
| `axion-validator` | Committee member: consensus, lanes, mempool and app votes. |
| `axion-p2p` | Peer connections, handshake and typed messages, with signature and QC checks. |
| `axion-wal` | The append-only log a validator keeps of what it signed. |
| `axion-giga` | Giga network rules: ordering, base fee, epochs and the app hash. |
| `axion-executor` | Executes an ordered road against the state and builds receipts. |
| `axion-flat-state` | In-memory FlatKV state, layered views, and LtHash commitments. |
| `axion-engine` | The execution engine interface and the sequential engines. |
| `axion-blockstm` | The Block-STM parallel engine. |
| `axion-ordering` | SIP-6 canonical transaction order. |
| `axion-evm-tx` | Transaction decoding and sender recovery. |
| `axion-gov` | Staking, governance and upgrade precompiles. |
| `axion-state-layout` | FlatKV keys. |
| `axion-lthash` | The lattice state hash. |
| `axion-rpc` | Ethereum JSON-RPC over HTTP and WebSocket. |
| `axion-crypto`, `axion-types` | Shared cryptography and types. |
| `axion-pq`, `axion-pq-auth` | Post-quantum signatures/hybrid key agreement and chapter-05 PQ account authorization (feature `pq`). |
| `axion-node` | The single-node devnet. |
| `axion-conformance` | Runs the specification's test vectors. |
| [PQ benchmark tools](tools/) | `axion-pqload` and `axion-pqscale` (results in [docs/pq-scale.md](docs/pq-scale.md)). |
| [Parity harness](parity/README.md) | Compares Axion with sei-chain. |
| [Fuzz targets](fuzz/Cargo.toml) | Fuzz targets, in a separate workspace. |

## Configuration

`axion-follow` has no configuration file of its own. It reads two input files and its flags. The committee file, `autobahn.json`, is the first argument. It lists the genesis committee and gives the EVM chain ID (`evm_chain_id`) and the genesis balances (`evm_alloc`), which are both required. The genesis file, given with `--genesis`, is a CometBFT genesis file. Axion reads the genesis time, the block gas limits and the Autobahn parameters from it.

### Flags

These flags apply to every node:

| Flag | Default | Effect |
| --- | --- | --- |
| `--data DIR` | none | Keeps the node key, state and history across restarts. Without it, state is in memory only. |
| `--peer host:port` | validators in `autobahn.json` | The validator to sync from. |
| `--rpc host:port` | off | Serves Ethereum JSON-RPC over HTTP and WebSocket. |
| `--forward URL` | off | Sends `eth_sendRawTransaction` on to that JSON-RPC server. |
| `--metrics host:port` | off | Serves Prometheus metrics and health probes. |
| `--role validator\|rpc\|archive` | none | Checks that the flags fit the role and sets its history. Needs `--data`. |
| `--history ROADS\|all\|none` | 4,320,000 roads | Block history to keep. A validator role keeps 1,024. Needs `--data`. `all` keeps every road. With a number, the node prunes older roads as it records new ones. `none` deletes the history already on disk. Without the flag, the node refuses to open a history longer than its default. |
| `--store redb\|changelog` | `redb` | State backend. |
| `--snapshots DIR` | off | Writes a state snapshot every `--snapshot-every` roads (10,000). Needs `--data` and `--store redb`. |
| `--import DUMP --app-hash HEX`, `--restore SNAPSHOT` | off | Starts from a sei-chain FlatKV dump or state sync snapshot. |
| `--receipts-mib N` | 256 | Memory for cached `eth_getBlockReceipts` answers. |
| `--min-free-gib N` | 10 | Warns at startup when the `--data` volume has less free space. 0 turns it off. |
| `--node-key FILE` | `node_key` in `--data` | Node key in sei-tendermint `node_key.json` format. |
| `--sequential` | off | Executes with sequential revm instead of Block-STM. |
| `--cpu-profile` | off | Serves CPU profiles on the metrics port to loopback callers. |

The validator key makes the node a committee member. A validator also needs `--data`, `--genesis` and the three address flags below.

| Flag | Default | Effect |
| --- | --- | --- |
| `--validator-key FILE` | none | Validator key in sei-tendermint `priv_validator_key.json` format. |
| `--validator-listen host:port` | none | Where other members connect. |
| `--validator-addr host:port` | none | The address it gives other members. |
| `--evm-rpc URL` | none | The EVM RPC URL it gives other members. |
| `--tick-ms MS` | 50 | How often it tries to make a lane block and to propose. |
| `--mempool-txs N` | 10,000 | Mempool size. |
| `--served-mib N`, `--served-roads N`, `--served-disk-gib N` | 4096, 65,536, 32 | Limits on the finalised roads it keeps for nodes outside the committee. |

The usage text also lists the upgrade flags (`--upgrades`, `--unsafe-skip-upgrades`, `--giga-test-upgrades`) and `--first-road`.

### Autobahn parameters

The genesis file sets the parameters of the first two epochs under `autobahn`. Later epochs inherit them. Data directories and snapshots from before the epoch parameter commitment need a fresh sync.

`lane_range_cap` limits how many blocks a road can take from each lane. `lane_buffer_cap` limits outstanding blocks per lane. With PQ consensus, Axion holds at most 60 unfinalised blocks per lane so tip proofs fit in one message.

`max_txs`, `max_gas` and `max_gas_wanted` limit the blocks a validator produces. They do not change the wire limits of 2,000 transactions and 2,048,000 transaction bytes per lane block. Execution still uses `consensus_params.block.max_gas`.

`view_timeout` is how long a view runs before the members vote to end it; the default is 1.5 s. `road_interval` paces roads and partial lane blocks. It defaults to 150 ms and must be positive and shorter than `view_timeout`. The old `min_road_block_interval` and `lane_block_interval` fields are parsed but ignored. `lane_vote_routing` set to `"owner"` sends each lane vote only to the lane's owner. The default, `"all"`, sends it to every member. Use `"owner"` only when every validator supports it; seid does not support it today. The [Autobahn parameter reader](crates/axion-giga/src/autobahn_params.rs) lists every field that Axion reads.

### Environment variables

`AXION_CPUS` sets the CPU budget that sizes every thread pool. Set it in a container that has a CPU request but no CPU limit. `TOKIO_WORKER_THREADS`, `RAYON_NUM_THREADS`, `AXION_SEAL_THREADS` and `AXION_RECOVER_THREADS` each override the size of one pool.

`RUST_LOG` sets the log filter. By default Axion logs at `info` and other crates at `warn`. Logs go to standard output.

`AXION_TRANSPORT=tls` carries peer connections over mutually authenticated TLS 1.3 across three sockets (control, bulk, and sync), instead of the SecretConnection that sei-chain uses. It works in both classical and `--features pq` builds, uses post-quantum algorithms only (ML-KEM-1024, AES-256-GCM-SHA384, and RFC 7250 raw public keys derived from the node seed), and supports optional `tls_rpk` hex pins per validator in `autobahn.json`. `AXION_TLS_SIG_ALG` selects `ml-dsa-65` or `ml-dsa-87` (default `ml-dsa-87`). Every node in the network must enable `AXION_TRANSPORT=tls` and set the same `AXION_TLS_SIG_ALG` (restarting together when upgrading); it is experimental and off by default.

At build time, `GIT_SHA` sets the commit that the `axion_follow_build_info` metric reports.

## Metrics and health

With `--metrics host:port`, the node serves Prometheus metrics on `/metrics`. Metrics that start with `axion_follow_` cover sync, execution, storage, RPC and CPU time per thread pool. A validator also exports metrics that start with `axion_validator_`, for consensus, lanes and peers. `axion_follow_latency_seconds` is the same histogram that seid exports for the Giga execution-finality SLO.

The same port serves two health probes. `/healthz` answers `ok` while the process runs. `/readyz` answers `ready` while the node is in sync, and `503 syncing` when it is not. With `--cpu-profile`, `/debug/pprof/profile?seconds=N` returns a CPU profile, but only to callers on a loopback address. The profiler walks frame pointers, so `SIGPROF` never invokes `_Unwind_Backtrace`. Without frame pointers the node logs a warning and stacks may be cut short or wrong. Even with them, stacks through aws-lc's assembly stop there. Each sample is charged to the caller of the function that was running because the frame-pointer walk records return addresses, not the interrupted instruction. Build with frame pointers for fuller stacks:

```sh
RUSTFLAGS="-C force-frame-pointers=yes" CFLAGS="-fno-omit-frame-pointer" cargo build --locked --profile profiling -p axion-follow
```

## Testing

The tests use the [Sei specification](https://github.com/sei-protocol/specs) revision pinned in [CI](.github/workflows/ci.yml). From an Axion checkout with a sibling specs clone, load the vectors without changing either checkout:

```sh
export SPECS_DIR=$(mktemp -d)
git -C ../specs archive ff9aa16d00e0db759ef73b7618a409d1f986f11a vectors | tar -x -C "$SPECS_DIR"
cargo test --workspace
scripts/conformance.sh --features pq
```

CI also runs the tests with `cargo nextest`, runs the crash tests, checks dependencies with `cargo deny`, and builds for aarch64.

The parity harness needs Go and a sei-chain checkout. While it runs, it copies its runner into that checkout, and it removes the runner when it ends. The [parity guide](parity/README.md) explains the output and the giga-testnet-0 replay.

```sh
SPECS_DIR=$PWD/../specs parity/run.sh ../sei-chain
```

The fuzz targets are in a [separate fuzz workspace](fuzz/Cargo.toml). They need a nightly toolchain and `cargo-fuzz`. This runs one target for 30 seconds:

```sh
cd fuzz && cargo +nightly fuzz run evm_tx_decode -- -max_total_time=30
```

## Benchmarks

Both early benchmarks used Axion [`dd80706b`](https://github.com/sei-protocol/axion/commit/dd80706b02fbfe424732cec6af3ed95d715e4d58). In the [offline benchmark](docs/ARCHITECTURE.md#offline-ceiling), Axion executed a median of 80,401 transfers a second on 8 vCPUs with Block-STM. In the [four-validator limits test](docs/ARCHITECTURE.md#limits), on 64-vCPU Graviton nodes, each validator included up to 206.8k transfer-noop transactions a second.

See the [40-validator PQ benchmarks](docs/ARCHITECTURE.md#40-validator-pq-benchmarks) for classical and ML-DSA-65 results on Axion build [`152a8e27`](https://github.com/sei-protocol/axion/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10) from the PQ stack, not `main`.

To measure the offline ceiling yourself, make inputs with [sei-load](https://github.com/sei-protocol/sei-load) and give them to the `ceiling` example:

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out "$HOME/ceil/transfer"   # in sei-load
cargo run --release -p axion-giga --example ceiling -- "$HOME/ceil/transfer" 2000 8      # in axion
```

The comment at the top of the [ceiling example](crates/axion-giga/examples/ceiling.rs) explains its options, such as `SEQUENTIAL`, `EVM2` and `EVM2_BLOCK_STM`.

## Contributing

Before you push, run the formatter, clippy and the tests:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

The fuzz workspace has its own lock file. When you change a dependency, update the [fuzz lock file](fuzz/Cargo.lock) too.

## License

Axion is licensed under Apache-2.0.
