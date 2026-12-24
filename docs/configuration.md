# Configuration

`axion` is configured through a layered model with strict precedence:

`CLI flags > AXION_* environment variables > axion.toml > built-in defaults`

`axion.toml` uses strict schema validation (`deny_unknown_fields`); unknown keys, malformed environment variables, or invalid genesis files fail with exit code `3`. Run `axion config show` to print the effective resolved configuration and `axion config validate` to check a configuration before starting a node.

## Home directory and subcommands

Passing `--home <dir>` (or `AXION_HOME=<dir>`) defaults paths to:

- `<home>/axion.toml`
- `<home>/genesis.json`
- `<home>/data`
- `<home>/keys/node.pem` and `<home>/keys/validator.pem`

`axion init --home <dir> --role validator|rpc|archive` scaffolds a home directory with keys, a native `genesis.json` template, and a valid `axion.toml`.

Key subcommands:

- `axion node --role validator|rpc|archive` — run the Axion node.
- `axion dev` — run a single-node devnet without consensus.
- `axion config show|validate` — inspect or validate effective configuration. On a PQ validator, `axion config validate --check-signer` also reads native genesis, the validator PEM and the committee certificates to check the local signer before startup. Plain `validate` skips this check.
- `axion genesis validate|hash` — validate or hash a native `genesis.json`.
- `axion key gen|show|pubkey|import-seid|cert-request|cert` — manage PKCS#8 PEM keys and [certify validator hot keys offline](pq-operations.md#certify-the-validators-hot-keys) with `--features pq`.
- `axion db inspect|prune` — inspect tip/history/disk usage or prune offline history.
- `axion snapshot inspect|restore|import` — inspect chapter 04 state-sync manifests, restore snapshots, or import FlatKV dumps.
- `axion status` — probe `/healthz`, `/readyz`, `/metrics`, and optional JSON-RPC.
- `axion completions <shell>` and `axion man --out-dir <dir>` — generate shell completions and man pages.

## Node roles

`--role` (or `[node].role` in `axion.toml`) checks a node's configuration and sets how much block history it keeps:

| Role | History | Rules |
| --- | --- | --- |
| `validator` | 1,024 roads by default | Needs validator key and addresses. Takes no `--forward`. |
| `rpc` | 4,320,000 roads by default | Takes no validator flags. |
| `archive` | Every road | Takes no validator flags. |

History means blocks and receipts. Every role answers state queries, such as `eth_call` and `eth_getBalance`, only at the latest block.

## `axion node` flags and `axion.toml`

Every runtime flag on `axion node` corresponds to a typed key in `axion.toml` (`[node]`, `[p2p]`, `[[p2p.peers]]`, `[rpc]`, `[metrics]`, `[storage]`, `[validator]`, `[runtime]`, `[upgrades]`, `[log]`, and `[pq]` with `--features pq`). Run `axion node --help` for the complete flag reference.

Common flags:

| Flag | Default | Effect |
| --- | --- | --- |
| `--genesis FILE` | `<home>/genesis.json` | Native Axion `genesis.json`. |
| `--data DIR` | `<home>/data` | Keeps state and history across restarts. |
| `--node-key FILE` | `<home>/keys/node.pem` | PKCS#8 PEM node identity key. |
| `--peer host:port` | `[[p2p.peers]]` in `axion.toml` | Follow a single validator peer address. |
| `--rpc host:port` | off | Serves Ethereum JSON-RPC over HTTP and WebSocket. |
| `--forward URL` | off | Forwards write JSON-RPC methods (`eth_sendRawTransaction`). |
| `--metrics host:port` | off | Serves Prometheus metrics and health probes. |
| `--role validator\|rpc\|archive` | none | Enforces role invariants and sets default history retention (omitting skips role checks). |
| `--history ROADS\|all\|none` | 4,320,000 roads (1,024 for `validator`, `all` for `archive`) | Block history retention (`all`, `none`, or positive road count). |
| `--store redb\|changelog` | `redb` | State storage backend. |
| `--snapshots-dir DIR`, `--state-sync-dir DIR`, `--snapshot-every N` | off | Periodic full or chapter 04 state-sync snapshot production. |
| `--receipts-mib N` | 256 | Memory budget for cached `eth_getBlockReceipts` answers. |
| `--max-simulations N` | `runtime.cpus` | Concurrent `eth_call` / `eth_estimateGas` simulations. |
| `--min-free-gib N` | 10 | Warns at startup when `--data` has less free space (`0` disables). |
| `--sequential` | off | Executes with sequential revm instead of Block-STM. |
| `--cpu-profile` | off | Serves CPU profiles on `/debug/pprof/profile` to loopback callers. |

Validator flags (for `--role validator`): `--validator-key`, `--validator-listen`, `--validator-addr`, `--evm-rpc`, `--tick-ms` (default 50), `--mempool-txs` (default 10,000), `--served-mib` (4096), `--served-roads` (65,536), and `--served-disk-gib` (32).

Offline restore and import live under `axion snapshot restore <path>` and `axion snapshot import <dump> --app-hash <hex>`.

## Environment variables

`AXION_CPUS` sets the CPU budget that sizes every thread pool. Set it in a container that has a CPU request but no CPU limit. `TOKIO_WORKER_THREADS`, `RAYON_NUM_THREADS`, `AXION_SEAL_THREADS`, and `AXION_RECOVER_THREADS` each override one pool.

`AXION_HOME` and `AXION_CONFIG` set default home and config paths. `AXION_LOG_LEVEL` and `AXION_LOG_FORMAT` (`text` or `json`) configure logging; `RUST_LOG` overrides the tracing filter (validated by `axion config validate`).

`AXION_TRANSPORT` and `AXION_TLS_SIG_ALG` configure the optional post-quantum TLS 1.3 peer transport; see [Peer transport](pq-operations.md#peer-transport). `AXION_SLH_SIGN_THREADS` sets the SLH-DSA signing pool on `--features pq` builds.

At build time, `GIT_SHA` sets the commit reported by `axion --version` and the `axion_build_info` metric.

## Docker

The Docker image contains `/usr/bin/axion` as its entrypoint. To follow the [local network](../README.md#quick-start) on Linux:

```sh
docker build -t axion .
docker run --network host \
  -v "$PWD/localnet/axion.toml:/etc/axion/axion.toml:ro" \
  -v "$PWD/localnet/genesis.json:/etc/axion/genesis.json:ro" \
  -v axion-data:/data \
  axion --config /etc/axion/axion.toml node --role rpc \
  --genesis /etc/axion/genesis.json --data /data --metrics 127.0.0.1:9464
```

## Metrics and health

With `--metrics host:port`, the node serves Prometheus metrics on `/metrics`. Metrics starting with `axion_` cover sync, execution, storage, RPC, and CPU time per thread pool. A validator also exports `axion_validator_*` metrics for consensus, lanes, and peers. `axion_latency_seconds` is the execution-finality histogram used for Giga SLOs.

The same port serves `/healthz` (`ok` while running) and `/readyz` (`ready` while in sync, `503 syncing` otherwise). With `--cpu-profile`, `/debug/pprof/profile?seconds=N` returns a frame-pointer CPU profile to loopback callers. Build with frame pointers for fuller stacks:

```sh
RUSTFLAGS="-C force-frame-pointers=yes" CFLAGS="-fno-omit-frame-pointer" cargo build --locked --profile profiling -p axion-follow --bin axion
```
