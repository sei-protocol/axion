# Axion

**A high-performance, post-quantum implementation of Sei Giga, written in Rust.**

Axion is a second, independent client for Sei's EVM-only Giga protocol. One binary, `axion-follow`, runs as a validator that helps produce the chain, or as a follower that checks it and serves the Ethereum JSON-RPC API. It takes part in [Autobahn](https://github.com/sei-protocol/sips/blob/main/sips/sip-6.md) consensus with [sei-chain](https://github.com/sei-protocol/sei-chain)'s validators on the same wire, executes the same blocks and must reach the same app hash on every road.

Three goals shape it:

- **Speed.** Use every core on every block, and keep consensus off the data path.
- **Post-quantum security.** Accounts, validators and peer links each have a post-quantum path.
- **Client diversity.** A second implementation in a second language, checked block by block against sei-chain.

[Quick start](#quick-start) · [Architecture](docs/ARCHITECTURE.md) · [Configuration](docs/configuration.md) · [Post-quantum operations](docs/pq-operations.md)

## How a transaction flows

Each validator has its own **lane**, a chain of blocks that only it produces. Consensus repeatedly picks a set of new blocks from all the lanes; each such decision is a **road**, the unit that Axion executes and commits.

1. A validator checks a transaction from `eth_sendRawTransaction` against its latest state, and seals it into its next lane block.
2. Autobahn orders certified lane blocks into roads. All validators propose lane blocks at once, and the leader orders references to them, not their bytes.
3. Every node puts the road's transactions in [SIP-6](https://github.com/sei-protocol/sips/blob/main/sips/sip-6.md) order, executes them in parallel with Block-STM, and computes the app hash.
4. Validators sign the app hash. A quorum of matching signatures forms the road's certificate, the **AppQC**. Every node checks its own app hash against it and stops at the first difference.

The [architecture overview](docs/ARCHITECTURE.md) covers the crates, threads, storage and benchmarks with their methods and hardware.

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

`axion-follow` cannot follow giga-testnet-0, which started without the genesis balances (`evm_alloc`) that Axion requires.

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

A large enough quantum computer breaks secp256k1 and Ed25519. Axion covers the three places a Sei network depends on them, using the NIST standards ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) and ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)).

| Layer | What Axion does | Proposal |
| --- | --- | --- |
| Accounts | An existing address binds an ML-DSA key and keeps its balance, nonce, code and contracts. After a cutoff set by governance, a bound account sends only with that key. | [SIP-5](https://github.com/sei-protocol/sips/blob/main/sips/sip-5.md) (final) |
| Batching | One signature covers 2 to 16 consecutive transactions from one sender. Each keeps its own nonce, fees and receipt. | [SIP-8](https://github.com/sei-protocol/sips/blob/main/sips/sip-8.md) (draft) |
| Validators | An offline SLH-DSA root key certifies the hot keys that sign consensus messages. The committee can switch schemes at an epoch boundary. | Axion's own design |
| Peer links | Mutually authenticated TLS 1.3 with ML-KEM-1024 and ML-DSA keys, on separate sockets for control, bulk and sync traffic. | [SIP-9](https://github.com/sei-protocol/sips/blob/main/sips/sip-9.md) (draft) |

SIP-5's initial profile is ML-DSA-44. Axion also implements ML-DSA-65, ML-DSA-87 and SLH-DSA-SHAKE-192f, which SIP-5 does not specify as account schemes.

**Why batching matters.** An ML-DSA-44 signature is 2,420 bytes, against 65 for secp256k1. On 40 ML-DSA-44 validators, an unbatched native transfer cost 102,236 gas, so the 2 Ggas road gas limit capped throughput at ~80k transfers/s with roads 97% full. Batching 16 transfers under one signature cut that to ~27.1k gas each and raised sustained throughput to ~265k.

[Post-quantum operations](docs/pq-operations.md) covers building, running and upgrading a post-quantum network. The [PQ scaling report](docs/pq-scale.md) measures batching by scheme and batch size.

## Quick start

You need Rust 1.100 or newer and OpenSSL 3. Build the node, then start four validators on your machine:

```sh
cargo build --release -p axion-follow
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
(cd localnet && ../target/release/axion-follow autobahn.json --genesis genesis.json --data follower \
  --rpc 127.0.0.1:8545 --metrics 127.0.0.1:9464)
```

For a live Giga network, use that network's `autobahn.json` and genesis file. See [Configuration](docs/configuration.md) for flags, node roles, Docker and metrics.

### Try contracts on a single node

`axion-node` is a smaller devnet with one node and no consensus. Stop the follower first, because both use port 8545.

```sh
cat > devnet-genesis.json <<'JSON'
{"chain_id": 713714, "gas_limit": 30000000, "alloc": [
  {"address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "balance": "1000000000000000000000"}
]}
JSON
cargo run --release -p axion-node -- --genesis devnet-genesis.json --data devnet-data --block-time 500
```

It serves JSON-RPC over HTTP on `127.0.0.1:8545` and WebSocket on `127.0.0.1:8546`.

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
