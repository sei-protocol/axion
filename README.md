# seth

A high-performance, EVM-only Sei chain client in Rust ("Sei + reth"). `seth` serves the JSON-RPC
surface specified in [sei-protocol/specs](https://github.com/sei-protocol/specs): read-only point
queries are answered natively from the node's on-disk state (FlatKV, ReceiptDB, BlockDB) and every
other method is forwarded to a reference EVM-only `seid`.

## Crates

| Crate | Purpose |
| --- | --- |
| `crates/rpc-server` | JSON-RPC 2.0 over HTTP and WebSocket (axum + tower) with the `requestSizeLimiter → rateLimit → gzip → vhost → cors → rpc` middleware chain, native method dispatch and proxy fallback. Builds the `seth` binary. |
| `crates/codec` | RLP helpers, keccak256, and protobuf decoders generated from the canonical sei-chain IDL in `proto/`. Renders receipts as JSON-RPC objects. |
| `crates/storage` | Read-only `KvReader` trait, a PebbleDB reader (Go/cgo shim in `pebble-go/`), FlatKV key mapping and row decoders, and direct LittDB readers for ReceiptDB and BlockDB. |
| `crates/proxy` | Forwards JSON-RPC payloads to the upstream `seid`. |
| `crates/conformance` | `seth-conformance`: records golden request/response vectors from `seid`, replays a corpus against a target, and diffs two live endpoints. |

## Build

Requires a stable Rust toolchain (`rust-toolchain.toml`) and Go 1.24+ with cgo for the PebbleDB
reader. `protoc` is vendored.

```sh
cargo build --workspace
cargo test --workspace
```

## Run

Proxy everything to a local EVM-only `seid`:

```sh
seth --listen 127.0.0.1:8546 --upstream http://127.0.0.1:8545
```

Serve point queries natively from an Autobahn data directory (`$HOME/.sei/data/autobahn`); state
reads are anchored to the FlatKV snapshot height `N` and heights below `N` are rejected:

```sh
seth --listen 127.0.0.1:8546 --data-dir ~/.sei/data/autobahn [--flatkv-snapshot <dir>]
```

Native methods: `eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`,
`eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`, `eth_getTransactionReceipt`.

## Conformance

`scripts/conformance.sh` runs the Phase 0 live differential (proxy mode vs. `seid`) and replays
the Phase 1 golden corpus from `specs` against a native `seth` serving the state fixture:

```sh
SPECS_DIR=../specs scripts/conformance.sh
```

Request lists that generate the corpus live in `crates/conformance/requests/`.
