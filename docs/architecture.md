# Architecture

This document describes Axion's architecture and compares it with seid. Paths are relative to the repository root of each client. Constants come from the code; every measured number comes from the commit and run cited in [Measurements](#measurements).

## Crates

| Crate | Role |
| --- | --- |
| `axion-follow` | The thin node binary: `main`, CLI, startup, and committee validator wiring. With `--validator-key` it also starts the committee member. |
| `axion-pipeline` | The road pipeline: syncs roads, decodes ahead, executes and seals, checks AppQCs, schedules saves and snapshots, serves RPC, and exports metrics. |
| `axion-admission` | Transaction admission, sender-recovery caching, and mempool submission against published head state. |
| `axion-storage` | Durable state and block history storage behind `State`, `History`, and `Store` (redb, sharded changelog, FlatKV import, disk accounting). |
| `axion-validator` | Autobahn committee member: consensus, lanes, mempool, app votes, persisted consensus record, served roads. |
| `axion-p2p` | Tendermint SecretConnection or, with `AXION_TRANSPORT=tls`, mutually authenticated TLS 1.3 on three sockets (control, bulk, sync); giga handshake, stream multiplexer, typed Giga RPCs, signature and QC verification. |
| `axion-giga` | Network rules on top of the executor: block context, SIP-6 ordering, base fee, cursor and epoch rows, AppHash. |
| `axion-executor` | Executes one ordered road against `FlatState`, builds receipts and the state hash. |
| `axion-flat-state` | In-memory FlatKV state, layered views, and LtHash commitments. |
| `axion-engine` | Engine interface and the `Sequential` reference engines (`revm` and `evm2`). |
| `axion-blockstm` | Block-STM engine. Its result must equal `Sequential`. |
| `axion-ordering` | SIP-6 canonical order of one cut. |
| `axion-evm-tx` | EIP-2718 decoding and sender recovery. |
| `axion-lthash` | Lattice hash: 1024 u16 limbs, order-independent, incremental. |
| `axion-state-layout` | FlatKV keys. |
| `axion-rpc` | Ethereum JSON-RPC over HTTP and WebSocket (jsonrpsee). State queries see the head only. |
| `axion-gov` | Staking, governance and upgrade precompile state. |
| `axion-wal` | Append-only segment log and slot file used by the validator. |
| `axion-crypto`, `axion-types` | Hashes, addresses, shared types. |
| `axion-state-sync` | State sync snapshots: chunking, manifests and proof checks. |
| `axion-pq`, `axion-pq-auth` | Post-quantum signatures/hybrid key agreement and chapter-05 PQ account authorization (feature `pq`). |
| `axion-slh` | Multi-threaded SLH-DSA-SHAKE signing (used by `axion-pq`; thread count set by `AXION_SLH_SIGN_THREADS`). |
| `axion-node` | Single-node devnet. |
| `axion-conformance` | Runs the protocol conformance vectors. |
| `tools/axion-pqload`, `tools/axion-pqscale` | PQ benchmark tools. |

## Threads

`axion-follow` is one process (`crates/axion-follow/src/main.rs`). `AXION_CPUS` sets its CPU budget; without it the budget is the CPUs the process may run on (`axion-pipeline/src/cpus.rs`).

| Pool | Threads | Priority | Work |
| --- | --- | --- | --- |
| Tokio | budget, or `TOKIO_WORKER_THREADS` | default | Networking, consensus, RPC, admission, road sync |
| `exec-*` (global Rayon) | min(budget, 16), or `RAYON_NUM_THREADS` | nice 19 | Execution, Block-STM workers, nonce reads for ordering |
| `seal-*` | max(budget / 8, min(budget, 8)), or `AXION_SEAL_THREADS` | nice 19 | Lattice hash and receipts of road N while road N+1 executes |
| `recover-*` | max(budget / 4, min(budget, 8)) on validators, max(budget / 2, min(budget, 8)) on followers, or `AXION_RECOVER_THREADS` | nice 19 | Decoding and sender recovery of roads ahead of execution |
| `axion-persist` | 1 | default | Syncs the consensus record before a message is sent (`axion-validator/src/persister.rs`) |
| `served-log` | 1 | default | Writes served roads to disk (`axion-validator/src/served.rs`) |
| `recorder` | 1 | nice 19 on a validator | Writes block history (`recorder.rs`) |
| `save`, `drop-layer`, `snapshot`, `disk` | 1 each | nice 19 | State saves every 1,000 roads, snapshots, disk usage sampling |

Bulk work runs at nice 19 so consensus and networking get the CPU first (`priority.rs`). The `axion_follow_thread_cpu_seconds_total` metric splits CPU time by these pools (`threads.rs`).

## Transaction flow

1. RPC. `eth_sendRawTransaction` reaches `axion-rpc`. Without `--forward`, a committee member checks the transaction against the head state published after each road, so admission never waits for execution (`axion-admission/src/lib.rs`).
2. Lane. Admitted transactions wait in the member's mempool (`axion-validator/src/mempool.rs`, at most 1,000 per sender). Every `--tick-ms` (50 ms) the member tries to cut a lane block within the genesis gas limits. Other members vote that the block is available (`lanes.rs`).
3. Road. Autobahn consensus (`consensus.rs`) finalises a road: a CommitQC over a range of lane blocks. The road holds the transactions of those lane blocks.
4. Decode. The follower decodes and recovers senders of up to 4 roads ahead on the `recover-*` pool.
5. Execute. `axion-giga/src/block.rs` orders the road by SIP-6 (`axion-ordering`) and runs it on Block-STM (or `Sequential` with `--sequential`). Writes stay staged.
6. Seal. While road N+1 executes on the staged state of N, the `seal-*` pool computes N's state hash (LtHash), receipt hash and AppHash. The AppHash covers chain ID, height, block hash, state hash, BUD hash, receipt hash and the previous AppHash. `axion-follow` runs the sei-chain compatibility mode, which hashes it in sei-chain's format; `crates/axion-giga/src/lib.rs` lists each deviation from the specification.
7. Apply and vote. The follower applies the staged writes. A member signs an app vote once the road is durable (`axion-validator/src/app.rs`). A quorum of matching votes is the road's AppQC.
8. Check. The follower checks each AppQC against its own AppHash and stops at the first mismatch. It queues up to 64 AppQCs ahead of execution and keeps the hashes of the last 4,096 roads for AppQCs that arrive late.
9. Receipts. The recorder writes transactions, receipts and logs to the history database. RPC readers see the new head when the road is announced.

## Storage

| Data | Where | Limits |
| --- | --- | --- |
| State rows, tip, LtHash | `state.redb` (`axion-storage/src/store.rs`), or with `--store changelog` 8 sharded append-only logs with all rows in memory (`axion-storage/src/changelog.rs`) | Saved every 1,000 roads; snapshot every 10,000 with `--snapshots` |
| Block history and tx index | `history.redb` | 4,320,000 roads by default (12 h at 100 roads/s, sei-chain's `LookbackWindow`); 1,024 on `--role validator` |
| Served roads | Memory tier, then one file per road on disk (`axion-validator/src/served.rs`) | `--served-mib` 4096, `--served-roads` 65,536, `--served-disk-gib` 32 (`axion-follow/src/validator.rs`) |
| Receipts JSON | Memory, by block hash (`axion-rpc/src/encoding.rs`) | `--receipts-mib` 256 |
| Consensus record, lane blocks | `validator/` via `axion-wal` | 60 unpruned blocks per lane |

The state database uses redb's default 1 GiB page cache; the history database uses 256 MiB (`axion-storage/src/store.rs`). The state hash is the LtHash of all FlatKV rows; each road merges its delta into a copy of the accumulator (`axion-lthash`).

## Axion and seid

| Dimension | Axion | seid (`014c57c08`) |
| --- | --- | --- |
| Consensus | `axion-validator`: an IO-free Autobahn state machine that follows sei-tendermint's rules; `axion-p2p` speaks the same wire | `sei-tendermint/internal/autobahn` in the same Go process as the app |
| Execution engine | Block-STM (`axion-blockstm`): multi-version memory, collaborative scheduler, re-execution on read change; coinbase credits commute | OCC (`giga/evmonly/occ.go`): speculative chunks over `occ_workers` (default GOMAXPROCS), in-order validation, serial back-off, sequential fallback |
| EVM | revm 43, with evm2 as an alternative interpreter | go-ethereum `core.ApplyMessage` (`giga/evmonly`) |
| Pipelining | Seal N while executing N+1; decode 4 roads ahead | Up to `max_blocks_in_flight` 3 blocks: one executing, the rest prepared (`sei-tendermint/internal/autobahn/execution`) |
| Ordering | SIP-6 (`axion-ordering`), nonces read in parallel | SIP-6 (`sei-tendermint/autobahn/evm/order.go`) |
| State store | FlatKV rows in redb, or sharded logs; LtHash in the same commit | FlatKV over pebble (`sei-db/state_db/sc/flatkv`) |
| Receipts | redb history database | LittDB bodies with a pebble tag index (`sei-db/receipt_db/littidx`) |
| Sender recovery | `recover-*` pool, max(budget / 4, min(budget, 8)) threads on validators and max(budget / 2, min(budget, 8)) on followers, roads ahead of execution; senders this node admitted are reused, at most 1,048,576 (`axion-admission/src/lib.rs`) | `parse_workers` goroutines, default GOMAXPROCS, with a cache of 4,194,304 verified senders (`sei-tendermint/autobahn/evm/parser.go`, `sei-tendermint/node/node.go`) |
| RPC | jsonrpsee 0.25 on Tokio, head state only | go-ethereum `rpc` server (`giga/evmonly/rpc`), in process |
| Memory | Rust ownership, mimalloc, no GC; bounded queues and caches listed above | Go GC with `gc_percent` 400 by default, heap capped from the container limit (`giga/config/config.go`) |
| Process | One Rust binary; bulk threads at nice 19 | One Go binary; goroutines share GOMAXPROCS |

Measured consequences, from the [live comparison](#live-comparison) unless noted:

| Dimension | Measurement | Axion | seid |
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

Axion's validators hold up to 4096 MiB of served roads by default, and its follower holds none. With `--served-mib 512`, validator RSS at transfer 100k falls from 6.4 GB to 1.5 GB, with 100k included in both runs ([Limits](#limits)).

At the [limits](#limits), Axion's validators include more than seid's on transfer-noop and CLOB zipfian, and the two match on transfer. On ERC20, Axion's validators hold 146k to 153k, while seid falls from 125k as its RPC node's volume fills, so that comparison may be storage-bound. Axion's follower falls behind first.

The [40-validator PQ benchmarks](#40-validator-pq-benchmarks) ran on Axion [`152a8e27`](https://github.com/sei-protocol/axion/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10) with different hardware, load and pass criteria, and did not run seid. They do not replace the four-validator comparison.

## Measurements

### Parity

Axion `dd80706b` against sei-chain `014c57c08d5a`, with the `specs` vectors at `d5bd24c4` (the CI pin):

```sh
GOTOOLCHAIN=go1.27.5 SPECS_DIR=../specs parity/run.sh ../sei-chain
```

Result: 543 cases, 0 differences, for both the sequential and the Block-STM engine; the staking-call parity test passes. The cases are 500 generated with seed 1 and the 43 cases of `vectors/03-evm-only-execution.json`. Each case compares block validity, gas, every receipt field and the full post-state.

### Offline ceiling

Decoding with sender recovery, execution and commit of recorded roads, with no network, on one machine: 8 vCPU Intel Xeon (model not exposed by the hypervisor), 31 GiB RAM. Inputs are 20,000 transactions from 20,000 senders, made by sei-load `a4474b7`:

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out ceil/transfer          # also erc20-transfer, clob
cargo run --release -p axion-giga --example ceiling -- ceil/transfer,ceil/erc20-transfer,ceil/clob 2000 8
```

Axion [`dd80706b`](https://github.com/sei-protocol/axion/commit/dd80706b02fbfe424732cec6af3ed95d715e4d58): nine rounds, 2,000 transactions a road, 8 threads, Block-STM:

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
| Axion | `dd80706b02fb`, `axion-follow` built for aarch64 with `cargo build --locked --release`, `AXION_CPUS=16`, all other flags default |
| seid | sei-chain `c81203dc78b3` (two commits before `014c57c08`: a mux stream fix and receipt store lookups), image `sei-chain:arm64-main-20261202095518-c81203d`, Giga defaults |
| Hardware | Harbor eu-central-1, nodepool `sei-validator-c8g`: Graviton arm64, 64 vCPU and 123.5 GiB per node, sized like c8g.16xlarge. One node per chain pod. Each chain pod requests 16 CPU and 48 GiB, memory limit 60 GiB, no CPU limit. gp3 volumes |
| Topology | 4 validators and 1 follower/RPC. Transactions go to the validators' port 8546, routed by sender shard. Receipts and heads come from the follower's port 8545 |
| Genesis | Chain 713794, genesis time 2026-11-16, fresh state for each client |
| Load | sei-load image `sha-03accc026ba2`, 16 shards of 8,000 accounts, one pod per shard (8 CPU, 8 GiB) on 6 other nodes |
| Command per shard | `seiload --config=phase-N.json --account-shard=$shard --send-batch-size=100 --max-in-flight=8000 --post-summary-flush-delay=45s`, with `--track-receipts=false` on shards 2 to 15 |
| Workloads | `EVMTransferNoop`, `EVMTransfer`, `ERC20`, `CLOB` zipfian (theta 0.99, 64 records) and `CLOB` uniform (1,271 records). CLOB operations: rest 2651, cancel 2651, cancel_missing 2802, post_only_reject 1859, take 36 |
| Steps | 10k, 25k, 50k, 75k, 100k, 125k tx/s offered (625 to 7,812.5 per shard), 240 s each, 60 s between workloads |
| Included tx/s, CPU, RSS | Prometheus, 15 s scrape, mean of the last 180 s of each step. Included: rate of `axion_follow_txs_total` or `sei_chain_giga_evmonly_txs_executed_total` per pod. CPU: `container_cpu_usage_seconds_total`. RSS: `max_over_time(container_memory_rss)` |
| Follower lag | Axion: highest validator `next_road` minus follower `next_road`, read in parallel every 2 s. seid: highest validator height minus follower height, every 5 s. The roads and blocks have different rates, so the units differ |
| AppHash | Axion's follower checks every road against its AppQC; no mismatch. seid: every 5 s, block hash and state root compared across the nodes at the RPC node's head and across the validators at the lowest validator head; 1,487 of 1,487 samples agreed |
| Latency | sei-load inclusion tracker. It falls behind at 25k to 50k on both clients, so latency is given only at 10k |
| RPC availability | seid: the same 1,487 samples of `eth_getBlockByNumber("latest")` to the follower, 10 s timeout, all answered. Axion: `eth_blockNumber` to the follower every 5 s, 10 s timeout, from CLOB zipfian 25k to the end; 536 of 536 answered |

These are the rates each client reached on this ladder, not absolute limits: the top step was 125k, and on transfer-noop Axion included all of it and seid 123.6k. [Limits](#limits) raises the load until each client stops gaining.

### Giga SLO

The ladder scored against the platform's Giga SLOs (`clusters/prod/monitoring/alerts/giga/slo.yaml` in platform `20f0f1f`). seid's execution finality SLO needs 99% of lane blocks executed within 250 ms of creation, from the `tendermint_internal_autobahn_data_latency` histogram. Axion records the same histogram as `axion_follow_latency_seconds`, but the ladder below predates it, so its Axion column uses a proxy: the mean time from lane block to CommitQC (`axion_validator_lane_final_seconds_total`) plus the mean execute time per road (`axion_follow_execute_seconds_total`). A mean leaves out the queue before execution, so the proxy can show only a clear pass or a clear fail. The Axion proxy comes from the main ladder (`5a35e191`); on transfer-noop, transfer and ERC20 the `dd80706b` pass differs by at most 0.006 s.

| Workload | seid: lane blocks within 250 ms | Axion proxy mean |
| --- | --- | --- |
| Transfer-noop | at least 99.99% at every step to 125k | 0.035 s at 10k to 0.049 s at 125k |
| Transfer | at least 99.89% at every step to 125k | 0.056 s at 100k, 0.23 s at 125k |
| ERC20 | at least 99.76% at every step to 125k | 0.053 s at 100k, 0.064 s at 125k |
| CLOB zipfian | 98.74% at 10k, 0% from 25k | 0.053 s at 25k, 0.41 s at 50k |
| CLOB uniform | 99.62% at 25k, 0% from 50k | 0.10 s at 25k, 0.55 s at 50k |

Liveness and quorum (the execute cursor advanced over 2 minutes, sampled every 30 s) held for both clients at every step: all 4 validators advanced. Axion's quorum counts advancing only, because its readiness probe fails on the 2026-11-16 genesis time.

### Limits

Same nodes and pod specs as the [live comparison](#live-comparison), with each client reset to genesis first: Axion on 2026-12-02 at 21:25Z, seid on 2026-12-03 at 00:10Z. seid's CLOB zipfian phase ran again from genesis at 02:10Z, because its RPC node filled its disk during ERC20.

| Item | Value |
| --- | --- |
| Axion | `dd80706b`. Validators run with `--served-mib 512` and `AXION_RECOVER_THREADS=16`. All five pods run with `AXION_CPUS=64` |
| seid | `c81203dc`, with `parse_workers` 32 and `early_speculation_workers` 32 in `app.toml [giga]` on all five pods. `occ_workers` is 0, so it uses GOMAXPROCS, which is 64 |
| Load | Same sei-load image and command. 32 shards of 6,000 accounts, one pod per shard (4 CPU requested). Receipts tracked on shard 0 only |
| Steps | transfer-noop, transfer and ERC20 at 125k, 150k, 175k, 200k, 250k and 300k offered. CLOB zipfian at 30k to 60k (Axion) and 10k to 30k (seid). Each step is 240 s with the last 180 s averaged, and there are 60 s between steps |
| Stop | Load rose until two steps in a row added at most 2% included tx/s, or until the chain collapsed. A step is held if included tx/s on the validators stayed within 5% of its own peak during the hold. The follower keeps up at a step if its lag did not grow through the hold |
| Finality | seid: the SLO histogram at 250 ms. Axion: not scored, because this Axion build exports no finality histogram |

Included tx/s is per validator. CPU is cores and RSS is GB, each the highest step in the phase. Follower lag is in roads for Axion (about 49 a second at transfer-noop 125k) and in blocks for seid.

| Workload | Client | Peak (offered) | Validators hold | Follower keeps up to | seid finality | CPU val / fol | RSS val / fol |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Transfer-noop | Axion | 206.8k (250k) | 199k to 207k at 200k to 300k | 175k (median 1 road) | | 18.7 / 15.6 | 3.0 / 2.9 |
| Transfer-noop | seid | 123.8k (125k) | 118k to 120k at 150k to 300k | every step (42 to 45 blocks) | met at every step, 99.09% or more | 18.6 / 17.0 | 2.4 / 3.8 |
| Transfer | Axion | 122.9k (125k) | 112k to 117k at 150k to 300k | below 125k (131 to 244 roads from 125k) | | 15.1 / 11.2 | 3.0 / 3.0 |
| Transfer | seid | 125.2k (250k) | 114k to 125k, not monotonic | every step (39 to 42 blocks) | met at every step, 99.04% or more | 23.0 / 20.4 | 2.7 / 4.8 |
| ERC20 | Axion | 162.4k (175k) | 146k to 153k at 200k to 300k | below 125k (over 1,100 roads from 125k) | | 24.0 / 18.8 | 3.6 / 17.3 |
| ERC20 | seid | 125.1k (125k) | 108k to 114k at 150k, 66k to 79k at 175k | 125k | 96.68% at 125k: fails | 26.8 / 24.0 | 6.3 / 7.0 |
| CLOB zipfian | Axion | 41.2k (45k) | 37.6k to 38.4k at 50k to 60k | not separable: the follower was still draining its ERC20 backlog | | 22.6 / 17.7 | 10.4 / 9.6 |
| CLOB zipfian | seid | 11.8k (15k) | 8.9k to 9.8k at 20k to 30k | every step (28 to 36 blocks) | met at 10k only | 7.6 / 8.6 | 25.7 / 27.3 |

Neither client ran out of CPU or load: both used at most 27 of 64 cores per pod, and the load pods kept up. seid's ERC20 steps at 150k and 175k ran while its RPC node's volume filled, so storage may bound that ceiling. The report attributes each ceiling from CPU profiles taken mid-step and from road metrics:
- Axion, transfer-noop: sender recovery took 70% of validator CPU and 82% of follower CPU at 250k.
- Axion, transfer and ERC20: execution per road. Once a road takes longer to execute than the interval between roads, roads grow and their rate drops from 49 a second to between 5 and 19 a second.
- Axion, CLOB zipfian: Block-STM conflicts on hot keys.
- seid, transfer-noop and transfer: sender recovery and ingest. At noop 250k, secp256k1 recovery took 29% of validator-0 CPU, `ParseTxs` 24% and `InsertTx` 15%.
- seid, CLOB zipfian: OCC re-execution on hot keys, with `executeTaskInto` at 30% and early speculation at 14%.

Thread count A/B: the same Axion chain right after the limit run, with no reset, rerun with `AXION_CPUS=16` and 8 recovery threads.

| Step | Validators, 64 / 16 CPUs | Follower, 64 / 16 CPUs |
| --- | --- | --- |
| Transfer 125k | 117.0k to 122.9k / 113.8k to 118.6k | 110.6k / 108.0k |
| Transfer-noop 200k | 197.8k to 200.0k / 198.6k to 202.2k | 180.7k / 163.6k |

Fewer threads cost the transfer-noop follower 17k tx/s, which the report attributes to sender recovery; the transfer ceiling barely moves. At transfer 100k with 16 CPUs and `--served-mib 512`, validators included 99.9k to 100.0k at 1.49 to 1.54 GB RSS, against 6.4 GB with the default 4096 MiB in the live comparison.

Agreement: Axion's follower matched the committee AppHash on every road, and 1,127 of 1,127 RPC probes answered. seid's state roots agreed in every sample: 216 of 216 on transfer-noop, 216 of 216 on transfer, 71 of 71 on ERC20 before the disk filled, and 180 of 180 on CLOB zipfian.

Disk growth per phase is `kubelet_volume_stats_used_bytes` per volume, from the start of the first step to the end of the last. Bytes per transaction divide that growth by the pod's executed transactions over the same window, and include compaction.

| Phase | Axion follower | Axion validator | seid RPC | seid validator |
| --- | --- | --- | --- | --- |
| Transfer-noop | 7.40 GB/min, 731 B/tx | 1.20 to 1.25 GB/min, 114 to 119 B/tx | 5.59 GB/min, 780 B/tx | 4.33 to 4.64 GB/min, 603 to 646 B/tx |
| Transfer | 5.79 GB/min, 859 B/tx | 0.17 to 0.19 GB/min, 25 to 28 B/tx | 10.34 GB/min, 1,449 B/tx | 6.70 to 7.22 GB/min, 939 to 1,011 B/tx |
| ERC20 (seid: 125k step only) | 7.14 GB/min, 999 B/tx | about 0 | 11.70 GB/min, 1,557 B/tx | -1.3 to 5.9 GB/min, with pruning cycles |

Axion prunes its validators' stores, so they stayed between 35 and 43 GB after transfer-noop. Its follower keeps all history and reached 623 GB of 1.5 TB. seid's RPC node stopped with `no space left on device` at 487 GB on a 500 GiB volume: 331 GB of receipts, 95 GB of FlatKV and 52 GB of block store.

### 40-validator PQ benchmarks

All results in this subsection were measured on Axion [`152a8e27`](https://github.com/sei-protocol/axion/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10), a build of the [PQ stack](https://github.com/sei-protocol/axion/pull/370) and the changes stacked on top of it, not `main`. See the [raw benchmark data](https://github.com/sei-protocol/axion/tree/de99b70f2438e0034f9b485e97015e6c615a31fe/pq40/raw) at [`de99b70f`](https://github.com/sei-protocol/axion/commit/de99b70f2438e0034f9b485e97015e6c615a31fe).

| Item | Value |
| --- | --- |
| Hardware and topology | One Harbor cluster, one 32-vCPU c7i.8xlarge per validator, 40 validators plus one follower |
| Transport | Two-connection TLS in every cell |
| Signatures | Both classical configurations use secp256k1 for accounts and Ed25519 for the committee. The singles, both batched configurations and the less concentrated mix use ML-DSA-65 for both accounts and committee |
| Load | Classical: four loaders with 8,000 accounts each, or one with 4,000. ML-DSA-65: one loader with 4,000 accounts except in the less concentrated mix |
| Pass rule | All three 120 s repeats must include at least 99% of offered transactions, have p99 below 2 s, agree on block hash and state root on all 41 nodes at a common height (not a full AppHash check), and have follower lag grow by no more than 5 blocks |
| Latency | Transaction creation to inclusion in a block on the follower. With multiple loaders, use the worst loader's p99 per repeat |

The knee is the highest passing offered rate, in tx/s. Parentheses show the median repeat's p99.

| Workload | Classical, four loaders | Classical, one loader | ML-DSA-65 singles | ML-DSA-65, 80% batched | ML-DSA-65, 98% batched |
| --- | --- | --- | --- | --- | --- |
| No-op | 112k (1.12 s) | 90k (0.84 s), loader-bound | 22k (0.63 s) | 80k (0.81 s) | 175k (1.13 s) |
| Native transfer | 125k (1.46 s) | 90k (0.94 s), loader-bound | 26k (0.69 s) | 80k (0.99 s) | 138k (1.14 s) |
| ERC20 | 72k (0.75 s) | 85k (1.03 s) | 26k (0.75 s) | 80k (1.02 s) | 100k (1.06 s) |
| CLOB | 58k (1.04 s) | 80k (1.28 s) | 26k (0.80 s) | 44k (1.04 s) | 44k (0.91 s) |

Batching senders send 500 tx/s and sign every 100 ms (50 transactions per signature). The 80% and 98% shares are of offered transactions; the planned ratios are 4.63 and 25.25 transactions per signature, respectively. The measured ratios at the knees match at this precision except at 98% for native transfer (25.23 at 138k) and CLOB (25.14 at 44k).

In the less concentrated mix, four loaders offer 80% of their traffic from senders at 40 tx/s signing every 500 ms (4.17 transactions per signature planned and measured).

- No-op: 68k knee (p99 1.04 to 1.20 s); 72k failed on p99 (2.29 s). At 80k, two of three repeats passed and one hit the road-fetch stall.
- Native transfer: the [completed search](https://github.com/sei-protocol/axion/blob/de99b70f2438e0034f9b485e97015e6c615a31fe/pq40/raw/bm4-transfer/state.json) found an 80k knee and a first failure at 85k. All three 80k repeats passed (79.5k to 79.7k tx/s included, p99 1.16 to 1.29 s). At 85k, two passed and one stalled (39.0k tx/s included); 90k also stalled (30.0k tx/s included).

No-op resource use at the knees, from one passing repeat each. Socket writes and core counts are summed over all 40 validators.

| Measurement | Classical, four loaders | ML-DSA-65 singles | ML-DSA-65, 80% batched | ML-DSA-65, 98% batched | Less concentrated mix |
| --- | --- | --- | --- | --- | --- |
| Transaction bytes | 110 | 3,381 | 790 | 207 | 869 |
| Peer socket writes per included transaction | 7.4 kB | 197 kB | 48 kB | 16 kB | 54 kB |
| Validator cores | 399 | 180 | 302 | 476 | 241 |
| Account-signature verification cores | 160 | 57 | 44 | 18 | 41 |

Committee signing and verification used about 0.15 cores per validator in each PQ cell. The [run findings](https://github.com/sei-protocol/axion/blob/de99b70f2438e0034f9b485e97015e6c615a31fe/pq40/findings.md) describe a road-fetch stall when executors read from a fixed peer: in `bm4-noop-c1`, 25 of 40 waited on `v-1`, leaving fewer than the 27 needed for an AppQC. Runs also hit the limit of 1,000 pending transactions per sender, and validators [ran out of memory at 48k unbatched transfers](https://github.com/sei-protocol/axion/blob/de99b70f2438e0034f9b485e97015e6c615a31fe/pq40/raw/unb-transfer/state.json).

### 25-validator transport comparison

No-op load in Harbor, with one 32-vCPU c7i.8xlarge per validator. Bandwidth is writes to peer sockets after framing on the first validator; CPU is summed over validators. See the [transport report](https://github.com/sei-protocol/axion/blob/8a4d9c41c520b16d662fa18d53837155f02c7907/pq-transport.md) and [raw 25-validator runs](https://github.com/sei-protocol/axion/tree/8a4d9c41c520b16d662fa18d53837155f02c7907/pq-transport/raw/harbor/pq25) at [`8a4d9c41`](https://github.com/sei-protocol/axion/commit/8a4d9c41c520b16d662fa18d53837155f02c7907).

The Ed25519 SecretConnection and TLS runs do not isolate the effect of transport. The TLS run used the newer CNSA-only TLS profile, and its build changed the load generator to submit each sender's transactions in order.

| Account / committee signatures and offered load | Comparison (Axion builds) | First validator's peer-socket writes (MB/s) | Validator cores | Inclusion latency |
| --- | --- | --- | --- | --- |
| secp256k1 / Ed25519, 5k tx/s | Cross-build: SecretConnection ([`dbf056d`](https://github.com/sei-protocol/axion/commit/dbf056d23a28a457524f5ba205f1687438571277)) to TLS ([`852c000`](https://github.com/sei-protocol/axion/commit/852c0001d604cb827cbeb2fa67df4e8dffc41919)) | 28.1 to 5.0 | | p50 / p99: 213 / 452 ms to 260 / 475 ms |
| ML-DSA-44 / ML-DSA-65, 2k tx/s | SecretConnection to TLS (both [`dbf056d`](https://github.com/sei-protocol/axion/commit/dbf056d23a28a457524f5ba205f1687438571277)) | 22.9 to 20.3 | 23.6 to 20.0 | |
| secp256k1 / Ed25519, 5k tx/s | TLS, lane votes to all ([`852c000`](https://github.com/sei-protocol/axion/commit/852c0001d604cb827cbeb2fa67df4e8dffc41919)) to lane votes to owner ([`14c4615`](https://github.com/sei-protocol/axion/commit/14c46158ffe08090e81cf6ffee34e4567e44a5df)) | 5.0 to 2.8 | 55.1 to 26.1 | p50: 260 to 267 ms |
