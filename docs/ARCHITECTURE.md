# Architecture

This document describes Seth at commit `dd80706b` and compares it with seid at sei-chain `014c57c08`. Paths are relative to the repository root of each client. Constants come from the code; every measured number comes from a run in [Measurements](#measurements).

## Crates

| Crate | Role |
| --- | --- |
| `seth-follow` | The node binary. Syncs roads, executes them, checks AppQCs, saves state, serves RPC. With `--validator-key` it is also a committee member. |
| `seth-validator` | Autobahn committee member: consensus, lanes, mempool, app votes, persisted consensus record, served roads. |
| `seth-p2p` | Tendermint SecretConnection, giga handshake, stream multiplexer, typed Giga RPCs, signature and QC verification. |
| `seth-giga` | Network rules on top of the executor: block context, SIP-6 ordering, base fee, cursor and epoch rows, AppHash. |
| `seth-executor` | Executes one ordered road against `FlatState`, builds receipts and the state hash. |
| `seth-engine` | Engine interface and the `Sequential` reference engine (revm). |
| `seth-blockstm` | Block-STM engine. Its result must equal `Sequential`. |
| `seth-ordering` | SIP-6 canonical order of one cut. |
| `seth-evm-tx` | EIP-2718 decoding and sender recovery. |
| `seth-lthash` | Lattice hash: 1024 u16 limbs, order-independent, incremental. |
| `seth-state-layout` | FlatKV keys. |
| `seth-rpc` | Ethereum JSON-RPC over HTTP and WebSocket (jsonrpsee). State queries see the head only. |
| `seth-gov` | Staking, governance and upgrade precompile state. |
| `seth-wal` | Append-only segment log and slot file used by the validator. |
| `seth-crypto`, `seth-types` | Hashes, addresses, shared types. |
| `seth-node` | Single-node devnet. |
| `seth-conformance` | Runs the `specs` vectors. |

## Threads

`seth-follow` is one process (`crates/seth-follow/src/main.rs`). `SETH_CPUS` sets its CPU budget; without it the budget is the CPUs the process may run on (`cpus.rs`).

| Pool | Threads | Priority | Work |
| --- | --- | --- | --- |
| Tokio | budget, or `TOKIO_WORKER_THREADS` | default | Networking, consensus, RPC, admission, road sync |
| `exec-*` (global Rayon) | min(budget, 16), or `RAYON_NUM_THREADS` | nice 19 | Execution, Block-STM workers, nonce reads for ordering |
| `seal-*` | min(budget, 8), or `SETH_SEAL_THREADS` | nice 19 | Lattice hash and receipts of road N while road N+1 executes |
| `recover-*` | min(budget, 8), or `SETH_RECOVER_THREADS` | nice 19 | Decoding and sender recovery of roads ahead of execution |
| `seth-persist` | 1 | default | Syncs the consensus record before a message is sent (`seth-validator/src/persister.rs`) |
| `served-log` | 1 | default | Writes served roads to disk (`seth-validator/src/served.rs`) |
| `recorder` | 1 | nice 19 on a validator | Writes block history (`recorder.rs`) |
| `save`, `drop-layer`, `snapshot`, `disk` | 1 each | nice 19 | State saves every 1,000 roads, snapshots, disk usage sampling |

Bulk work runs at nice 19 so consensus and networking get the CPU first (`priority.rs`). The `seth_follow_thread_cpu_seconds_total` metric splits CPU time by these pools (`threads.rs`).

## Transaction flow

1. RPC. `eth_sendRawTransaction` reaches `seth-rpc`. Without `--forward`, a committee member checks the transaction against the head state published after each road, so admission never waits for execution (`seth-follow/src/admission.rs`).
2. Lane. Admitted transactions wait in the member's mempool (`seth-validator/src/mempool.rs`, at most 1,000 per sender). Every `--tick-ms` (50 ms) the member tries to cut a lane block within the genesis gas limits. Other members vote that the block is available (`lanes.rs`).
3. Road. Autobahn consensus (`consensus.rs`) finalises a road: a CommitQC over a range of lane blocks. The road holds the transactions of those lane blocks.
4. Decode. The follower decodes and recovers senders of up to 4 roads ahead on the `recover-*` pool.
5. Execute. `seth-giga/src/block.rs` orders the road by SIP-6 (`seth-ordering`) and runs it on Block-STM (or `Sequential` with `--sequential`). Writes stay staged.
6. Seal. While road N+1 executes on the staged state of N, the `seal-*` pool computes N's state hash (LtHash), receipt hash and AppHash. The AppHash covers chain ID, height, block hash, state hash, BUD hash, receipt hash and the previous AppHash. `seth-follow` runs the giga-testnet-0 compatibility mode, which hashes it in sei-chain's format; `crates/seth-giga/src/lib.rs` lists each deviation from the specification.
7. Apply and vote. The follower applies the staged writes. A member signs an app vote once the road is durable (`seth-validator/src/app.rs`). A quorum of matching votes is the road's AppQC.
8. Check. The follower checks each AppQC against its own AppHash and stops at the first mismatch. It queues up to 64 AppQCs ahead of execution and keeps the hashes of the last 4,096 roads for AppQCs that arrive late.
9. Receipts. The recorder writes transactions, receipts and logs to the history database. RPC readers see the new head when the road is announced.

## Storage

| Data | Where | Limits |
| --- | --- | --- |
| State rows, tip, LtHash | `state.redb` (`store.rs`), or with `--store changelog` 8 sharded append-only logs with all rows in memory (`changelog.rs`) | Saved every 1,000 roads; snapshot every 10,000 with `--snapshots` |
| Block history and tx index | `history.redb` | 4,320,000 roads by default (12 h at 100 roads/s, sei-chain's `LookbackWindow`); 1,024 on `--role validator` |
| Served roads | Memory tier, then one file per road on disk (`seth-validator/src/served.rs`) | `--served-mib` 4096, `--served-roads` 65,536, `--served-disk-gib` 32 (`seth-follow/src/validator.rs`) |
| Consensus record, lane blocks | `validator/` via `seth-wal` | 60 unpruned blocks per lane |

The state database uses redb's default 1 GiB page cache; the history database uses 256 MiB (`store.rs`). The state hash is the LtHash of all FlatKV rows; each road merges its delta into a copy of the accumulator (`seth-lthash`).

## Seth and seid

| Dimension | Seth (`dd80706b`) | seid (`014c57c08`) |
| --- | --- | --- |
| Consensus | `seth-validator`: an IO-free Autobahn state machine that follows sei-tendermint's rules; `seth-p2p` speaks the same wire | `sei-tendermint/internal/autobahn` in the same Go process as the app |
| Execution engine | Block-STM (`seth-blockstm`): multi-version memory, collaborative scheduler, re-execution on read change; coinbase credits commute | OCC (`giga/evmonly/occ.go`): speculative chunks over `occ_workers` (default GOMAXPROCS), in-order validation, serial back-off, sequential fallback |
| EVM | revm 42 | go-ethereum `core.ApplyMessage` (`giga/evmonly`) |
| Pipelining | Seal N while executing N+1; decode 4 roads ahead | Up to `max_blocks_in_flight` 3 blocks: one executing, the rest prepared (`sei-tendermint/internal/autobahn/execution`) |
| Ordering | SIP-6 (`seth-ordering`), nonces read in parallel | SIP-6 (`sei-tendermint/autobahn/evm/order.go`) |
| State store | FlatKV rows in redb, or sharded logs; LtHash in the same commit | FlatKV over pebble (`sei-db/state_db/sc/flatkv`) |
| Receipts | redb history database | LittDB bodies with a pebble tag index (`sei-db/receipt_db/littidx`) |
| Sender recovery | `recover-*` pool, min(budget, 8) threads, roads ahead of execution; senders this node admitted are reused, at most 1,048,576 (`seth-follow/src/admission.rs`) | `parse_workers` goroutines, default GOMAXPROCS, with a cache of 4,194,304 verified senders (`sei-tendermint/autobahn/evm/parser.go`, `sei-tendermint/node/node.go`) |
| RPC | jsonrpsee 0.25 on Tokio, head state only | go-ethereum `rpc` server (`giga/evmonly/rpc`), in process |
| Memory | Rust ownership, mimalloc, no GC; bounded queues and caches listed above | Go GC with `gc_percent` 400 by default, heap capped from the container limit (`giga/config/config.go`) |
| Process | One Rust binary; bulk threads at nice 19 | One Go binary; goroutines share GOMAXPROCS |

Measured consequences, from the [live comparison](#live-comparison) unless noted:

| Dimension | Measurement | Seth | seid |
| --- | --- | --- | --- |
| Execution engine | CLOB zipfian, 125k offered: included tx/s on validators | 39.1k to 39.3k | 8.9k |
| Execution engine | CLOB uniform, 125k offered: included tx/s on validators | 33.9k to 34.3k | 10.3k |
| Execution engine | CLOB zipfian, 125k offered: validator CPU cores | 19.4 | 6.8 |
| Process | Transfer, 100k offered: validator CPU cores | 9.7 | 17.4 |
| Process | ERC20, 100k offered: validator CPU cores | 13.3 | 20.4 |
| Memory | Transfer, 100k offered: validator / follower RSS GB | 6.4 / 1.2 | 2.1 / 3.7 |
| Memory | CLOB zipfian, 125k offered: validator / follower RSS GB | 14.2 / 8.7 | 23.0 / 23.0 |
| Sender recovery | Transfer, 125k offered: follower included tx/s | 117.7k, with `recover-*` at 56% of follower CPU | 125.1k |
| Pipelining | Transfer, 100k offered: follower lag | median 1 road, max 31 | 41 blocks |
| RPC | Transfer-noop, 10k offered: inclusion latency p50 / p99 s | 0.12 / 0.25 | 0.14 / 1.29 |

Seth's validators hold up to 4096 MiB of served roads that its follower does not; a Seth follower on the same workload stays at 1.2 GB. The ladder report attributes most of the validator RSS gap to that cache. It did not measure it with a heap profile.

## Measurements

### Parity

Seth `dd80706b` against sei-chain `014c57c08d5a`, with the `specs` vectors at `d5bd24c4` (the CI pin):

```sh
GOTOOLCHAIN=go1.27.4 SPECS_DIR=../specs parity/run.sh ../sei-chain
```

Result: 543 cases, 0 differences, for both the sequential and the Block-STM engine; the staking-call parity test passes. The cases are 500 generated with seed 1 and the 43 cases of `vectors/03-evm-only-execution.json`. Each case compares block validity, gas, every receipt field and the full post-state.

### Offline ceiling

Decoding with sender recovery, execution and commit of recorded roads, with no network, on one machine: 8 vCPU Intel Xeon (model not exposed by the hypervisor), 31 GiB RAM. Inputs are 20,000 transactions from 20,000 senders, made by sei-load `a4474b7`:

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out ceil/transfer          # also erc20-transfer, clob
cargo run --release -p seth-giga --example ceiling -- ceil/transfer,ceil/erc20-transfer,ceil/clob 2000 8
```

Nine rounds, 2,000 transactions a road, 8 threads, Block-STM:

| Workload | Gas/tx | Median tx/s | Range |
| --- | --- | --- | --- |
| Transfer | 21,000 | 80,401 | 72,020 to 82,531 |
| ERC20 transfer | 28,686 | 76,683 | 67,954 to 81,635 |
| CLOB | 481,424 | 37,816 | 29,618 to 39,249 |

The AppHash was the same in every round. This bounds what one follower on this machine can execute; it does not include consensus, RPC or load generation.

### Live comparison

Same hardware and topology for both clients, run on 2026-12-02 by a separate session; its report and configs are the source of every number above.

| Item | Value |
| --- | --- |
| Seth | `dd80706b02fb`, `seth-follow` built for aarch64 with `cargo build --locked --release`, `SETH_CPUS=16`, all other flags default |
| seid | sei-chain `c81203dc78b3` (two commits before `014c57c08`: a mux stream fix and receipt store lookups), image `sei-chain:arm64-main-20261202095518-c81203d`, Giga defaults |
| Hardware | Harbor eu-central-1, nodepool `sei-validator-c8g`: Graviton arm64, 64 vCPU and 123.5 GiB per node, sized like c8g.16xlarge. One node per chain pod. Each chain pod requests 16 CPU and 48 GiB, memory limit 60 GiB, no CPU limit. gp3 volumes |
| Topology | 4 validators and 1 follower/RPC. Transactions go to the validators' port 8546, routed by sender shard. Receipts and heads come from the follower's port 8545 |
| Genesis | Chain 713794, genesis time 2026-11-16, fresh state for each client |
| Load | sei-load image `sha-03accc026ba2`, 16 shards of 8,000 accounts, one pod per shard (8 CPU, 8 GiB) on 6 other nodes |
| Command per shard | `seiload --config=phase-N.json --account-shard=$shard --send-batch-size=100 --max-in-flight=8000 --post-summary-flush-delay=45s`, with `--track-receipts=false` on shards 2 to 15 |
| Workloads | `EVMTransferNoop`, `EVMTransfer`, `ERC20`, `CLOB` zipfian (theta 0.99, 64 records) and `CLOB` uniform (1,271 records). CLOB operations: rest 2651, cancel 2651, cancel_missing 2802, post_only_reject 1859, take 36 |
| Steps | 10k, 25k, 50k, 75k, 100k, 125k tx/s offered (625 to 7,812.5 per shard), 240 s each, 60 s between workloads |
| Included tx/s, CPU, RSS | Prometheus, 15 s scrape, mean of the last 180 s of each step. Included: rate of `seth_follow_txs_total` or `sei_chain_giga_evmonly_txs_executed_total` per pod. CPU: `container_cpu_usage_seconds_total`. RSS: `max_over_time(container_memory_rss)` |
| Follower lag | Seth: highest validator `next_road` minus follower `next_road`, read in parallel every 2 s. seid: highest validator height minus follower height, every 5 s. The roads and blocks have different rates, so the units differ |
| AppHash | Seth's follower checks every road against its AppQC; no mismatch. seid: every 5 s, block hash and state root compared across the nodes at the RPC node's head and across the validators at the lowest validator head; 1,487 of 1,487 samples agreed |
| Latency | sei-load inclusion tracker. It falls behind at 25k to 50k on both clients, so latency is given only at 10k |
| RPC availability | seid: the same 1,487 samples of `eth_getBlockByNumber("latest")` to the follower, 10 s timeout, all answered. Seth: `eth_blockNumber` to the follower every 5 s, 10 s timeout, from CLOB zipfian 25k to the end; 536 of 536 answered |

These are the rates each client reached on this ladder, not absolute limits: the top step was 125k, and on transfer-noop Seth included all of it and seid 123.6k.

### Giga SLO

The ladder scored against the platform's Giga SLOs (`clusters/prod/monitoring/alerts/giga/slo.yaml` in platform `20f0f1f`). seid's execution finality SLO needs 99% of lane blocks executed within 250 ms of creation, from the `tendermint_internal_autobahn_data_latency` histogram. Seth records the same histogram as `seth_follow_latency_seconds`, but the ladder below predates it, so its Seth column uses a proxy: the mean time from lane block to CommitQC (`seth_validator_lane_final_seconds_total`) plus the mean execute time per road (`seth_follow_execute_seconds_total`). A mean leaves out the queue before execution, so the proxy can show only a clear pass or a clear fail. The Seth proxy comes from the main ladder (`5a35e191`); on transfer-noop, transfer and ERC20 the `dd80706b` pass differs by at most 0.006 s.

| Workload | seid: lane blocks within 250 ms | Seth proxy mean |
| --- | --- | --- |
| Transfer-noop | at least 99.99% at every step to 125k | 0.035 s at 10k to 0.049 s at 125k |
| Transfer | at least 99.89% at every step to 125k | 0.056 s at 100k, 0.23 s at 125k |
| ERC20 | at least 99.76% at every step to 125k | 0.053 s at 100k, 0.064 s at 125k |
| CLOB zipfian | 98.74% at 10k, 0% from 25k | 0.053 s at 25k, 0.41 s at 50k |
| CLOB uniform | 99.62% at 25k, 0% from 50k | 0.10 s at 25k, 0.55 s at 50k |

Liveness and quorum (the execute cursor advanced over 2 minutes, sampled every 30 s) held for both clients at every step: all 4 validators advanced. Seth's quorum counts advancing only, because its readiness probe fails on the 2026-11-16 genesis time.
