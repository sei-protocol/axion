# Seth

**Highly experimental: Seth is a work in progress, is not usable, and its APIs and layout will change.**

Seth is an EVM-only Sei client in Rust, written from the `sei-protocol/specs` specification rather than from `sei-chain`. The specification's vectors are its conformance tests, and `parity/` compares it with sei-chain block by block. It implements the Giga node protocol: Autobahn consensus, EVM-only execution, and the FlatKV lattice state commitment. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes how it works and how it differs from seid; [docs/PLAN.md](docs/PLAN.md) lists what is done.

## Running a devnet

`seth-node` runs a single-node devnet. It loads a genesis file, orders its mempool by SIP-6 each block, executes with Block-STM, and appends every block to `blocks.jsonl` in the data directory. On restart it replays that log. It serves Ethereum JSON-RPC, including `eth_subscribe` to `newHeads`, on `--rpc` (default `127.0.0.1:8545`) and `--ws` (default `127.0.0.1:8546`); both ports accept HTTP and WebSocket. That is enough for `cast`, Foundry and sei-load. State queries only see the head block.

```sh
cat > genesis.json <<'JSON'
{"chain_id": 713714, "gas_limit": 30000000, "alloc": [
  {"address": "0x1000000000000000000000000000000000000001", "balance": "1000000000000000000000"}
]}
JSON
cargo run --release -p seth-node -- --genesis genesis.json --data seth-data --block-time 500
```

## Following a Giga network

`seth-follow` syncs a Giga network from a committee validator, executes every road in the giga-testnet-0 compatibility mode and stops at the first app hash that differs from the one the committee signed. It needs the network's `autobahn.json`, and with `--data` it keeps its node key and state across restarts.

```sh
docker build -t seth-follow .
docker run -v "$PWD/autobahn.json:/etc/seth/autobahn.json:ro" \
  -v "$PWD/genesis.json:/etc/seth/genesis.json:ro" -v seth-follow:/data \
  -p 9464:9464 seth-follow /etc/seth/autobahn.json --genesis /etc/seth/genesis.json --data /data --metrics 0.0.0.0:9464
```

`--genesis FILE` is the network's genesis file. Every road executes at its `consensus_params.block.max_gas` gas limit, as on sei-chain. The EVM chain ID is `autobahn.json`'s `evm_chain_id`, which it must set, and its `evm_alloc`, when set, gives the listed accounts their wei at the genesis `initial_height` while every other account starts with no state instead of 2^200 wei, as on sei-chain.

`--metrics` serves Prometheus metrics: the next and last checked road, execution and save time, and peer switches. A committee member also serves `seth_validator_*` series: the last finalised road, proposals and votes it sent, and its lane blocks with their time to finality.

### State and history

With `--data` the follower refuses to start if its state followed a different genesis committee or first road from `autobahn.json`, or a different `evm_chain_id`, `evm_alloc` or genesis `max_gas`, or if its state was saved without them. `--history ROADS` keeps the last ROADS roads of block history, 4,320,000 by default (sei-chain's default lookback window), dropping older ones as it records, at most four per recorded road, so a history longer than that shrinks over the next roads; their transactions are indexed on disk beside them. `--history all` keeps every road, so the history's disk use grows without limit. Without `--history`, it refuses to open a history holding more roads than the default rather than drop them. `--history none` keeps no history and records nothing, deleting `history.redb` on opening; the RPC then serves only the last executed road. `--history` needs `--data`. `--role validator|rpc|archive`, which needs `--data`, checks the flags fit one responsibility and sets its history: a validator needs the validator flags, takes no `--forward` and keeps 1,024 roads unless `--history` names at most 8,184, which never merge; an RPC follower takes no validator flags and keeps some history; an archive takes no validator flags and keeps `--history all`. Without `--role` nothing is checked or set.

`--store changelog` keeps the state in eight sharded append-only logs with every row in memory instead of in `state.redb`. `--snapshots DIR` writes a state snapshot every `--snapshot-every` roads (10,000 by default) and needs `--store redb`. `--min-free-gib N` warns at startup when the `--data` volume has less than N GiB free, 10 by default; 0 turns the warning off.

`SETH_CPUS` caps the threads Seth sizes its pools from; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#threads).

`SETH_TRANSPORT=tls` carries peer connections over TLS 1.3 on two sockets a peer, one for votes and QCs and one for lane blocks and roads, in place of the SecretConnection sei-chain speaks. Every node of a network must set it, so it suits a network of Seth nodes only: a node on one transport fails the handshake with a node on the other.

### RPC

`--rpc host:port` serves Ethereum JSON-RPC over HTTP and WebSocket from the executed state. With `--data` it also serves the blocks, transactions, receipts and logs it executed. `--forward URL` sends `eth_sendRawTransaction` on to that JSON-RPC server, typically a validator's EVM RPC, and passes back its answer; without it the follower takes no transactions unless it runs as a committee member. `eth_getBlockReceipts` writes each block's receipts JSON once and serves it to every caller while the receipts held take at most `--receipts-mib N`, 256 MiB by default, dropping the oldest block first but always keeping the newest, even when it alone takes more.

`--node-key FILE` takes the node key from a sei-tendermint `node_key.json` instead of `--data`/`node_key`, so the follower can stand in for a node named in `autobahn.json`.

### Committee member

`--validator-key FILE` runs the follower as a member of the genesis committee, with the key in sei-tendermint's `priv_validator_key.json` format. It needs `--data`, which keeps what the member signs under `validator/`, and `--validator-listen host:port` where the other members connect, `--validator-addr host:port` and `--evm-rpc URL` that it advertises to them, and takes the network's `genesis_time` from `--genesis`. A view runs for genesis `autobahn.view_timeout`, 1.5s when absent, before the member votes to end it. As seid does, the member takes part in five roads back to back and then in at most one per genesis `autobahn.min_road_block_interval`, which is 200ms when absent and unlimited when zero. With genesis `autobahn.lane_vote_routing` set to `"owner"`, the member sends each lane vote to the lane's owner alone, the owner sends every member the LaneQC it forms, and when a view timeout passes with the vote's block not finalised, the member sends every member the LaneQC it holds for the block, or the vote when it holds none (specs 02 §2.9). The default, `"all"`, sends every vote to every member; a network with a validator that does not implement the parameter, such as seid today, must keep it. `--tick-ms MS` sets how often it tries to produce a lane block and to propose, 50 by default, and `--mempool-txs N` how many transactions its mempool holds, 10,000 by default. The member dials every other validator in `autobahn.json`, takes part in consensus and lane availability with them, and signs an app vote for each road the follower executes. Without `--forward`, `eth_sendRawTransaction` puts a transaction on the member's own lane once it passes the checks that would otherwise make a block holding it invalid, and its nonce is not below the sender's. Its lane blocks keep to the genesis `max_gas_wanted` and `max_gas`, as sei-chain's do: it refuses a transaction whose gas limit is above either, and ends a block before its transactions' gas limits add up to more. `--served-mib N`, `--served-roads N` and `--served-disk-gib N` bound the finalised roads the member keeps to serve nodes outside the committee: in memory 4096 MiB by default, on disk 65,536 roads and 32 GiB by default. It moves into each new epoch once consensus finalises the last road of the one before, holding the lanes that epoch and the one before it have, and, as seid does, those of its anchor's two epochs until an AppQC moves the anchor on. A validator that rejoins gets a new lane, and the member keeps the old lane's log on disk until the anchor leaves that lane's epoch. On opening, it removes every lane log it does not hold. A member that leaves the committee stops producing lane blocks, queues its unfinalised transactions again and keeps following roads.
