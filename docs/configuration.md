# Configuration

`axion-follow` has no configuration file of its own. It reads two input files and its flags. The committee file, `autobahn.json`, is the first argument. It lists the genesis committee and gives the EVM chain ID (`evm_chain_id`) and the genesis balances (`evm_alloc`), which are both required. The genesis file, which every node needs, is given with `--genesis` and is a CometBFT genesis file. Axion reads the genesis time, the block gas limits and the Autobahn parameters from it.

`evm_alloc` sets the balances the chain starts with, and every other account starts empty. A node refuses to start without one, or with one that funds no account. It also refuses to resume a chain that started with another `evm_alloc`, so changing the balances means starting again from an empty data directory.

## Node roles

`--role` checks a node's flags and sets how much block history it keeps:

| Role | History | Flags |
| --- | --- | --- |
| `validator` | 1,024 roads by default | Needs the validator flags. Takes no `--forward`. |
| `rpc` | 4,320,000 roads by default | Takes no validator flags. |
| `archive` | Every road | Takes no validator flags. |

History means blocks and receipts. Every role answers state queries, such as `eth_call` and `eth_getBalance`, only at the latest block.

## Flags

These flags apply to every node:

| Flag | Default | Effect |
| --- | --- | --- |
| `--genesis FILE` | required | The CometBFT genesis file. |
| `--data DIR` | none | Keeps the node key, state and history across restarts. Without it, state is in memory only. |
| `--peer host:port` | validators in `autobahn.json` | The validator to sync from. |
| `--rpc host:port` | off | Serves Ethereum JSON-RPC over HTTP and WebSocket. |
| `--forward URL` | off | Sends `eth_sendRawTransaction` on to that JSON-RPC server. |
| `--metrics host:port` | off | Serves Prometheus metrics and health probes. |
| `--role validator\|rpc\|archive` | none | Checks that the flags fit the role and sets its history. Needs `--data`. |
| `--history ROADS\|all\|none` | 4,320,000 roads | Block history to keep. A validator role keeps 1,024. Needs `--data`. `all` keeps every road. With a number, the node prunes older roads as it records new ones. `none` deletes the history already on disk. Without the flag, the node refuses to open a history longer than its default. |
| `--store redb\|changelog` | `redb` | State backend. |
| `--snapshots DIR` | off | Writes a state snapshot every `--snapshot-every` roads (10,000). Needs `--data` and `--store redb`. |
| `--state-sync-snapshots DIR` | off | Writes a state sync snapshot every `--snapshot-every` roads. If `--snapshots` is not set, that default becomes 32,768. Needs `--data` and `--store redb`. |
| `--import DUMP --app-hash HEX`, `--restore SNAPSHOT` | off | Starts from a sei-chain FlatKV dump or state sync snapshot. |
| `--receipts-mib N` | 256 | Memory for cached `eth_getBlockReceipts` answers. |
| `--min-free-gib N` | 10 | Warns at startup when the `--data` volume has less free space. 0 turns it off. |
| `--node-key FILE` | `node_key` in `--data` | Node key in sei-tendermint `node_key.json` format. |
| `--sequential` | off | Executes with sequential revm instead of Block-STM. |
| `--cpu-profile` | off | Serves CPU profiles on the metrics port to loopback callers. |

The validator key makes the node a committee member. A validator also needs `--data` and the three address flags below.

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

## Autobahn parameters

The genesis file sets the parameters of the first two epochs under `autobahn`. Later epochs inherit them. Data directories and snapshots from before the epoch parameter commitment need a fresh sync.

`lane_range_cap` limits how many blocks a road can take from each lane. `lane_buffer_cap` limits outstanding blocks per lane. With PQ consensus, Axion holds at most 60 unfinalised blocks per lane so tip proofs fit in one message.

`max_txs`, `max_gas` and `max_gas_wanted` limit the blocks a validator produces. They do not change the wire limits of 2,000 transactions and 2,048,000 transaction bytes per lane block. Execution still uses `consensus_params.block.max_gas`.

`view_timeout` is how long a view runs before the members vote to end it; the default is 1.5 s. `road_interval` paces roads and partial lane blocks. It defaults to 150 ms and must be positive and shorter than `view_timeout`. The old `min_road_block_interval` and `lane_block_interval` fields are parsed but ignored. `lane_vote_routing` set to `"owner"` sends each lane vote only to the lane's owner. The default, `"all"`, sends it to every member. Use `"owner"` only when every validator supports it; seid does not support it today. The [Autobahn parameter reader](../crates/axion-giga/src/autobahn_params.rs) lists every field that Axion reads.

## Environment variables

`AXION_CPUS` sets the CPU budget that sizes every thread pool. Set it in a container that has a CPU request but no CPU limit. `TOKIO_WORKER_THREADS`, `RAYON_NUM_THREADS`, `AXION_SEAL_THREADS` and `AXION_RECOVER_THREADS` each override the size of one pool.

`RUST_LOG` sets the log filter. By default Axion logs at `info` and other crates at `warn`. Logs go to standard output.

`AXION_TRANSPORT` and `AXION_TLS_SIG_ALG` configure the optional post-quantum TLS 1.3 peer transport; see [Peer transport](pq-operations.md#peer-transport).

At build time, `GIT_SHA` sets the commit that the `axion_follow_build_info` metric reports.

## Docker

The Docker image contains only `axion-follow`. To follow the [local network](../README.md#quick-start), run both commands from the Axion checkout. `--network host` lets the container reach validators on the host's loopback address, and works on Linux only. Stop any other follower that uses port 9464 first.

```sh
docker build -t axion-follow .
docker run --network host -v "$PWD/localnet/autobahn.json:/etc/axion/autobahn.json:ro" \
  -v "$PWD/localnet/genesis.json:/etc/axion/genesis.json:ro" -v axion-follow:/data \
  axion-follow /etc/axion/autobahn.json --genesis /etc/axion/genesis.json \
  --data /data --metrics 127.0.0.1:9464
```

## Metrics and health

With `--metrics host:port`, the node serves Prometheus metrics on `/metrics`. Metrics that start with `axion_follow_` cover sync, execution, storage, RPC and CPU time per thread pool. A validator also exports metrics that start with `axion_validator_`, for consensus, lanes and peers. `axion_follow_latency_seconds` is the same histogram that seid exports for the Giga execution-finality SLO.

The same port serves two health probes. `/healthz` answers `ok` while the process runs. `/readyz` answers `ready` while the node is in sync, and `503 syncing` when it is not. With `--cpu-profile`, `/debug/pprof/profile?seconds=N` returns a CPU profile, but only to callers on a loopback address. The profiler walks frame pointers, so `SIGPROF` never invokes `_Unwind_Backtrace`. Without frame pointers the node logs a warning and stacks may be cut short or wrong. Even with them, stacks through aws-lc's assembly stop there. Each sample is charged to the caller of the function that was running because the frame-pointer walk records return addresses, not the interrupted instruction. Build with frame pointers for fuller stacks:

```sh
RUSTFLAGS="-C force-frame-pointers=yes" CFLAGS="-fno-omit-frame-pointer" cargo build --locked --profile profiling -p axion-follow
```
