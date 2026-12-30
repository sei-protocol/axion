# Axion

🌌 **A high-performance, post-quantum implementation of Sei Giga, written in Rust.**

Axion is a second, independent client for Sei's EVM-only Giga protocol. One binary, `axion`, runs as a validator (`axion node --role validator`) that helps produce the chain, or as a follower (`axion node --role rpc|archive`) that checks it and serves the Ethereum JSON-RPC API, along with subcommands for keys, config, genesis, offline DB maintenance, snapshots, status, and a single-node devnet. It takes part in [Autobahn](https://github.com/sei-protocol/sips/blob/main/sips/sip-0006.md) consensus with [sei-chain](https://github.com/sei-protocol/sei-chain)'s validators on the same wire, executes the same blocks and must reach the same app hash on every road.

Three goals shape it:

- **Speed.** Use every core on every block, and keep consensus off the data path.
- **Post-quantum security.** Accounts, validators and peer links each have a post-quantum path.
- **Client diversity.** A second implementation in a second language, checked block by block against sei-chain.

[Quick start](#quick-start) · [Architecture](docs/architecture.md) · [Configuration](docs/configuration.md) · [Post-quantum operations](docs/pq-operations.md)

## How a transaction flows

Each validator has its own **lane**, a chain of blocks that only it produces. Consensus repeatedly picks a set of new blocks from all the lanes; each such decision is a **road**, the unit that Axion executes and commits.

1. A validator checks a transaction from `eth_sendRawTransaction` against its latest state, and seals it into its next lane block.
2. Autobahn orders certified lane blocks into roads. All validators propose lane blocks at once, and the leader orders references to them, not their bytes.
3. Every node puts the road's transactions in [SIP-6](https://github.com/sei-protocol/sips/blob/main/sips/sip-0006.md) order, executes them in parallel with Block-STM, and computes the app hash.
4. Validators sign the app hash. A quorum of matching signatures forms the road's certificate, the **AppQC**. Every node checks its own app hash against it and stops at the first difference.

The [architecture overview](docs/architecture.md) covers the crates, threads, storage and benchmarks with their methods and hardware.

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
| Peer transport | sei-tendermint's SecretConnection, or optional post-quantum TLS 1.3 on three sockets ([SIP-9](https://github.com/sei-protocol/sips/blob/main/sips/sip-0009.md)) | SecretConnection |
| Post-quantum | Account authorization ([SIP-5](https://github.com/sei-protocol/sips/blob/main/sips/sip-0005.md)), same-sender batching ([SIP-8](https://github.com/sei-protocol/sips/blob/main/sips/sip-0008.md)) and PQ committee keys with `--features pq`; PQ TLS transport in both builds | Classical |

Sei Giga in `sei-chain` is under active development, and Axion tracks new features as they land. A [parity harness](parity/README.md) runs the same blocks through both clients and reports every difference in validity, gas, receipts and post-state.

## Why it is fast

- **Every validator proposes.** Throughput uses the whole committee's bandwidth rather than one proposer's.
- **Parallel execution that rarely retries.** Block-STM runs a transaction again only when a value it read changes. Fee credits to the coinbase commute, so they never conflict.
- **Stages overlap.** While one road executes, Axion computes the previous road's hashes and recovers the senders of the next four.
- **A state hash with no tree to rewrite.** Each road adds its changes to a running lattice hash (LtHash), with no Merkle trie to update.
- **Consensus comes first.** Execution and hashing run at low CPU priority, so votes are not delayed by bulk work.
- **No garbage collector.** Queues and caches are bounded, and there are no GC pauses.

### Measured

| ML-DSA-44 signatures | Native EVM transfers/s |
| --- | --- |
| Unbatched | ~80k |
| Batched, 16 per signature | ~265k |

40 validators spread across 5 AWS regions in Europe and US East, with post-quantum accounts, consensus and TLS.

## Post-quantum

Axion covers post-quantum cryptography across accounts, validators and peer links, using the NIST standards ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) and ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)).

| Layer | What Axion does | Proposal |
| --- | --- | --- |
| Accounts | An existing address binds an ML-DSA key and keeps its balance, nonce, code and contracts. After a cutoff set by governance, a bound account sends only with that key. | [SIP-5](https://github.com/sei-protocol/sips/blob/main/sips/sip-0005.md) (final) |
| Batching | One signature covers 2 to 16 consecutive transactions from one sender. Each keeps its own nonce, fees and receipt. | [SIP-8](https://github.com/sei-protocol/sips/blob/main/sips/sip-0008.md) (draft) |
| Validators | An offline SLH-DSA root key certifies the hot keys that sign consensus messages. The committee can switch schemes at an epoch boundary. | Axion's own design |
| Peer links | Optional mutually authenticated TLS 1.3 with ML-KEM-1024 and ML-DSA keys (`AXION_TRANSPORT=tls`, off by default), on separate sockets for control, bulk and sync traffic. | [SIP-9](https://github.com/sei-protocol/sips/blob/main/sips/sip-0009.md) (draft) |

Axion defaults to ML-DSA-65 (NIST FIPS 204 Level 3) for post-quantum accounts and committees, with SLH-DSA-SHAKE-192f as the hash-based backup. ML-DSA-44 (SIP-5's initial profile) and ML-DSA-87 remain selectable via configuration and CLI flags.

**Why batching matters.** An ML-DSA-65 signature is 3,309 bytes (2,420 bytes for ML-DSA-44), against 65 for secp256k1. With SIP-5's verification and calldata gas, an unbatched ML-DSA-44 native transfer costs 112,236 gas (previously 102,236 at 40,000, where 40 ML-DSA-44 validators hit the 2 Ggas road gas limit at ~80k transfers/s with roads 97% full), while batching 16 transfers under one signature cuts that to 27,709 gas each (previously ~27.1k, which raised sustained throughput to ~265k).

[Post-quantum operations](docs/pq-operations.md) covers building, running and upgrading a post-quantum network.

## Quick start

You need Rust 1.101 or newer and OpenSSL 3. Build the node, then start four validators on your machine:

```sh
cargo build --release -p axion-follow --bin axion
scripts/localnet.sh
```

The [script](scripts/localnet.sh) writes keys, configuration and logs to `localnet/`. Each `localnet/validator*.log` shows `app hash matches the committee` as roads are finalised. Ask validator 0 for the latest block number:

```sh
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:8550
```

The network funds the first development account of Hardhat and Anvil. Its private key is public, so use it only for testing. To fund another account, set `FUNDED=0x...` when you run the script.

To stop the network and delete its data:

```sh
kill $(cat localnet/validators.pid)
rm -r localnet
```

### Follow a network

A follower executes each road and checks its app hash against the one the committee signed. To follow the local network:

```sh
(cd localnet && ../target/release/axion --config axion.toml node --role rpc \
  --genesis genesis.json --data follower \
  --rpc 127.0.0.1:8545 --metrics 127.0.0.1:9464)
```

For a live Giga network, use that network's `axion.toml` and `genesis.json`. See [Configuration](docs/configuration.md) for subcommands, `axion.toml`, node roles, Docker and metrics.

### Try contracts on a single node

`axion dev` runs a single-node devnet with no consensus. Stop any follower first, because both use port 8545.

```sh
./target/release/axion dev --block-time 500
```

It serves JSON-RPC over HTTP and WebSocket on `127.0.0.1:8545` (and `127.0.0.1:8546`). Pass `--genesis <file>` to override the built-in devnet genesis or `--data <dir>` for persistent state.

## Contributing

Before you push, run the formatter, clippy and the tests:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

The conformance tests read their vectors from `SPECS_DIR`, at the revision that [CI](.github/workflows/ci.yml) pins. [Development](docs/development.md) covers the crates, conformance run, fuzzing and benchmarks, and the [parity harness](parity/README.md) compares Axion with sei-chain.

## License

Axion is licensed under [Apache-2.0](LICENSE.md).
