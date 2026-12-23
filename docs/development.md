# Development

## Crates

| Crate | What it does |
| --- | --- |
| `axion-follow` | The `axion` CLI binary: clap subcommands, `axion.toml` config, startup, offline utilities, and committee validator wiring. |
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
| `axion-state-sync` | State sync snapshots: chunking, manifests and proof checks. |
| `axion-pq` | Post-quantum signatures and hybrid key agreement (feature `pq`). |
| `axion-pq-auth` | Post-quantum account authorization (feature `pq`). |
| `axion-slh` | Multi-threaded SLH-DSA-SHAKE signing (feature `pq`). |
| `axion-node` | The single-node devnet. |
| `axion-conformance` | Runs the protocol conformance tests. |
| [PQ benchmark tools](../tools/) | `axion-pqload` and `axion-pqscale`. |
| [Parity harness](../parity/README.md) | Compares Axion with sei-chain. |
| [Fuzz targets](../fuzz/Cargo.toml) | Fuzz targets, in a separate workspace. |

## Before you push

Before you push, run the formatter, clippy and the tests:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

The conformance tests read their vectors from the directory in `SPECS_DIR`, so `cargo test --workspace` needs it set. [CI](../.github/workflows/ci.yml) pins the revision of those vectors; point `SPECS_DIR` at the same revision and run `scripts/conformance.sh --features pq` to reproduce its conformance run.

[CI](../.github/workflows/ci.yml) also runs the tests with the `pq` feature and `cargo nextest`, the crash tests, `cargo deny`, the [parity harness](../parity/README.md) against sei-chain and an aarch64 build, and pins the inputs each of them needs.

The [fuzz targets](../fuzz/Cargo.toml) are in a separate workspace with its own lock file. When you change a dependency, update the [fuzz lock file](../fuzz/Cargo.lock) too. This runs one target for 30 seconds with a nightly toolchain and `cargo-fuzz`:

```sh
cd fuzz && cargo +nightly fuzz run evm_tx_decode -- -max_total_time=30
```

To measure the offline execution ceiling yourself, make inputs with [sei-load](https://github.com/sei-protocol/sei-load) and give them to the [`ceiling` example](../crates/axion-giga/examples/ceiling.rs):

```sh
go run ./cmd/offline-inputs -kind transfer -senders 20000 -out "$HOME/ceil/transfer"   # in sei-load
cargo run --release -p axion-giga --example ceiling -- "$HOME/ceil/transfer" 2000 8      # in axion
```
