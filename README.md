# Axion

**A fast, post-quantum Rust client for Sei Giga.**

Axion is a second, independent client for Sei's EVM-only Giga protocol, written in Rust. One binary, `axion-follow`, runs as a validator that helps produce the chain or as a follower that checks it and serves the Ethereum JSON-RPC API. It takes part in [Autobahn](https://github.com/sei-protocol/sips/blob/main/sips/sip-6.md) consensus with [sei-chain](https://github.com/sei-protocol/sei-chain)'s validators on the same wire, executes the same blocks and must reach the same app hash on every road.

Three goals shape it:

- **Speed.** Use every core on every block, and keep consensus off the data path.
- **Post-quantum security.** Accounts, validators and peer links each have a post-quantum path, behind one build feature.
- **Client diversity.** A second implementation in a second language, checked block by block against sei-chain.

## How a transaction flows

1. A validator admits the transaction from `eth_sendRawTransaction` against its latest head state, keeps it in its mempool and seals it into its own lane block.
2. Autobahn consensus orders certified lane blocks into roads. Every validator proposes lane blocks at once; the leader orders references to them, not their bytes.
3. Every node orders the road's transactions by [SIP-6](https://github.com/sei-protocol/sips/blob/main/sips/sip-6.md), executes them in parallel with Block-STM, and computes the state hash, the receipts hash and the app hash.
4. Validators sign the app hash. A quorum of matching signatures is the road's AppQC, and every node checks its own app hash against it and stops at the first difference.

The [architecture overview](docs/ARCHITECTURE.md) covers the crates, threads, storage and every benchmark with its method and hardware.

## Axion and sei-chain

Both clients run the same protocol and agree on every block. They differ in how they get there.

| Design choice | Axion | sei-chain (`seid`) |
| --- | --- | --- |
| Language and runtime | Rust, no garbage collector, mimalloc, bounded queues and caches | Go, garbage collected (`gc_percent` 400 by default) |
| Process | One binary for every role; bulk work at nice 19 so consensus and networking get the CPU first | One binary; consensus, execution and RPC goroutines share GOMAXPROCS |
| Consensus | An IO-free Autobahn state machine that follows sei-tendermint's rules and speaks its wire | Autobahn inside `sei-tendermint`, in the same process as the app |
| Parallel execution | Block-STM: multi-version memory, a collaborative scheduler, re-execution only when a read changes; coinbase credits commute so they never conflict | OCC: speculative chunks, in-order validation, serial back-off and a sequential fallback |
| EVM | revm, with evm2 as an alternative interpreter | go-ethereum `core.ApplyMessage` |
| Pipelining | Seals road N while road N+1 executes; decodes and recovers senders 4 roads ahead | Up to 3 blocks in flight: one executing, the rest prepared |
| State | FlatKV rows in redb, with the LtHash state commitment in the same commit; or sharded append-only logs in memory | FlatKV over Pebble |
| History | Separate redb history database; validators do consensus and execution and keep 1,024 roads, while RPC and archive followers keep the rest | LittDB bodies with a Pebble index |
| Peer transport | sei-tendermint's SecretConnection, or optional post-quantum TLS 1.3 on three sockets ([SIP-9](https://github.com/sei-protocol/sips/blob/main/sips/sip-9.md)) | SecretConnection |
| Post-quantum | Account authorization ([SIP-5](https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md)), same-sender batching ([SIP-8](https://github.com/sei-protocol/sips/blob/main/sips/sip-8.md)) and PQ committee keys with `--features pq`; PQ TLS transport in both builds | Classical |

Where sei-chain's Giga network differs from the protocol, Axion copies it in a compatibility mode, and the [list of deviations](crates/axion-giga/src/lib.rs) names each one. A [parity harness](parity/README.md) runs the same blocks through both clients and reports every difference in validity, gas, receipts and post-state.

`axion-follow` does not follow giga-testnet-0. That network started without an `evm_alloc` and gave every account with no state a balance of 2^200 wei, which Axion does not do, so adding an `evm_alloc` does not make it followable.

## Why it is fast

- **Every validator proposes.** Lanes let all validators disseminate transactions at once, so throughput uses the whole committee's bandwidth rather than one proposer's.
- **Admission never waits for execution.** A validator checks new transactions against the head state published after each road.
- **Senders are recovered ahead of time.** A dedicated pool decodes and recovers the senders of the next 4 roads while the current one executes, and reuses senders the node already admitted.
- **Execution and sealing overlap.** While road N+1 executes on the staged state of road N, another pool computes road N's state hash, receipts and app hash.
- **Parallel execution that rarely retries.** Block-STM re-executes a transaction only when a value it read changes, and fee credits to the coinbase commute instead of conflicting on every transaction.
- **A state hash with no tree to rewrite.** LtHash is homomorphic: each road adds its delta to the accumulator, with no Merkle trie to update.
- **No garbage collector.** Memory is owned and every queue and cache is bounded, so there are no GC pauses.
- **Consensus comes first.** Execution, sealing and recovery run at nice 19; under TLS, votes travel on their own socket, so a lost lane-block segment does not hold them back.

### Measured against sei-chain

Same hardware and topology for both clients: 4 validators and 1 follower on 64-vCPU Graviton nodes, loaded by [sei-load](https://github.com/sei-protocol/sei-load). Included transactions per second per validator, at the highest offered rate each client reached. Axion [`dd80706b`](https://github.com/sei-protocol/axion/commit/dd80706b02fbfe424732cec6af3ed95d715e4d58), sei-chain `c81203dc`.

| Workload | Axion | sei-chain | Axion PQ, unbatched | Axion PQ, 98% batched |
| --- | --- | --- | --- | --- |
| Transfer, no-op | 206.8k | 123.8k | 22k | 175k |
| ERC20 transfer | 162.4k | 125.1k | 26k | 100k |
| Native transfer | 122.9k | 125.2k | 26k | 138k |
| CLOB | 41.2k | 11.8k | 26k | 44k |

The two PQ columns come from a different run: 40 validators on 32-vCPU c7i.8xlarge nodes, ML-DSA-65 for accounts and committee, on a build of the PQ stack ([`152a8e27`](https://github.com/sei-protocol/axion/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10)) rather than `main`. Each is the highest offered rate that passed three 120 s repeats. On that network, classical signatures reached 112k no-op transactions a second, so compare the PQ columns with that, not with the 4-validator ones. The CLOB row is zipfian hot keys in the 4-validator run.

At 100k transfers a second, Axion's validators used 9.7 cores against sei-chain's 17.4. At 10k no-op transactions a second, inclusion latency p99 was 0.25 s against 1.29 s. On one 8-vCPU machine with no network, Axion executes a median of 80,401 transfers a second.

Axion is not ahead everywhere. Native transfers are level, its follower falls behind before its validators do, and at full load its validators hold more memory for served roads unless `--served-mib` is lowered. The [measurements](docs/ARCHITECTURE.md#measurements) give every caveat.

## Post-quantum

A large enough quantum computer breaks secp256k1 and Ed25519. Axion's post-quantum work covers all three places a Sei network depends on them: account signatures, validator signatures and the links between peers. It uses only NIST-standard schemes, ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) and ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), and names every scheme by an ID, so a network can change schemes without a new transaction format or a hard fork.

| Layer | What Axion does | Proposal |
| --- | --- | --- |
| Accounts | An existing address binds an ML-DSA-65 key (`0x08`) and keeps its balance, nonce, code and contracts. After a governance-set cutoff, a bound account sends only with its post-quantum key. New accounts can be created and funded atomically by a sponsor. SLH-DSA-SHAKE-192f (`0x0b`) is registered as a hash-based backup, and governance can enable ML-DSA-87 (`0x09`). Deprecating a scheme locks the accounts that use it. | [SIP-5](https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md) |
| Batching | One signature covers 2 to 16 consecutive-nonce transactions from one sender. Each member keeps its own nonce, fees and receipt, and the signature is verified once for the whole batch. | [SIP-8](https://github.com/sei-protocol/sips/blob/main/sips/sip-8.md) |
| Validators | Each validator certifies hot keys with an offline SLH-DSA-SHAKE-192f root key. Hot keys sign votes, proposals and lane blocks with ML-DSA-65, ML-DSA-87 or SLH-DSA-SHAKE-192f, and a schedule fixed at genesis switches the committee's scheme at an epoch boundary. | |
| Peer links | With `AXION_TRANSPORT=tls`, peers talk over mutually authenticated TLS 1.3 with ML-KEM-1024 key exchange and ML-DSA raw public keys, on three sockets: control, bulk and sync. Without it, a PQ committee adds ML-KEM-768 to the SecretConnection key agreement. | [SIP-9](https://github.com/sei-protocol/sips/blob/main/sips/sip-9.md) |

**Why batching matters.** A post-quantum signature is about 50 times larger than a secp256k1 one, so its bytes, not its verification, bound throughput. On 40 validators, ML-DSA-65 single transactions peaked at 22k no-op transactions a second, against 112k classical. With 98% of transactions batched, the same network included 175k, and each transaction carried 207 bytes instead of 3,381. Those numbers come from the PQ stack, not `main`; the [40-validator PQ benchmarks](docs/ARCHITECTURE.md#40-validator-pq-benchmarks) and [PQ scaling report](docs/pq-scale.md) have the method and the full results.

**Why three sockets.** On one TCP connection, a lost segment of a lane block holds back every vote queued behind it. Separate control, bulk and sync connections keep votes moving while blocks and catch-up traffic flow.

Post-quantum accounts, batching and committee keys are a build feature, not a default: the classical build refuses a network that turns any of them on. The TLS transport works in both builds. The quick start below shows both builds.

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
| `axion-conformance` | Runs the protocol conformance tests. |
| [PQ benchmark tools](tools/) | `axion-pqload` and `axion-pqscale` (results in [docs/pq-scale.md](docs/pq-scale.md)). |
| [Parity harness](parity/README.md) | Compares Axion with sei-chain. |
| [Fuzz targets](fuzz/Cargo.toml) | Fuzz targets, in a separate workspace. |

## Contributing

Before you push, run the formatter, clippy and the tests:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

The conformance tests read their vectors from the directory in `SPECS_DIR`, so `cargo test --workspace` needs it set. [CI](.github/workflows/ci.yml) pins the revision of those vectors; point `SPECS_DIR` at the same revision and run `scripts/conformance.sh --features pq` to reproduce its conformance run.

[CI](.github/workflows/ci.yml) also runs the tests with the `pq` feature and `cargo nextest`, the crash tests, `cargo deny`, the [parity harness](parity/README.md) against sei-chain and an aarch64 build, and pins the inputs each of them needs.

The [fuzz targets](fuzz/Cargo.toml) are in a separate workspace with its own lock file. When you change a dependency, update the [fuzz lock file](fuzz/Cargo.lock) too. This runs one target for 30 seconds with a nightly toolchain and `cargo-fuzz`:

```sh
cd fuzz && cargo +nightly fuzz run evm_tx_decode -- -max_total_time=30
```

To measure the offline execution ceiling yourself, make inputs with [sei-load](https://github.com/sei-protocol/sei-load) and give them to the [`ceiling` example](crates/axion-giga/examples/ceiling.rs):

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out "$HOME/ceil/transfer"   # in sei-load
cargo run --release -p axion-giga --example ceiling -- "$HOME/ceil/transfer" 2000 8      # in axion
```

## License

Axion is licensed under Apache-2.0.
