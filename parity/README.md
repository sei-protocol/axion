# sei-chain parity

Checks that Seth and sei-chain's `giga/evmonly` executor produce the same
result for the same block and pre-state: block validity, gas used, every
receipt field, and the full post-state.

`sei-chain/` is a Go runner that executes the specs execution vectors and
seeded random blocks through sei-chain and writes each case with its output.
`seth/` runs the same cases through `seth-executor`, once with each engine, and
prints every field that differs. Blocks are given already ordered, so canonical ordering is not
compared.

The runner also generates chains that run EVM-only staking from an
autobahn.json with `evm_governance` and `evm_staking`. Each block of a chain
is a case whose pre-state is the post-state of the block before it, and whose
context gives the consensus epoch the block is in and the one it closes. The
runner builds the custom precompiles from the autobahn.json as a node does, so
the chains cover staking's genesis at the first block, its place in the
begin- and end-block order, and its epoch snapshots. It also writes
autobahn.json files that change one part of a valid one, each with whether a
node starts from it, and Seth reads each and compares whether it accepts it.
The runner is built under `sei-tendermint/internal` for that, since the node's
registry is internal to sei-tendermint.

Every case runs under Sei Amsterdam (`sei-amsterdam`). Seth fixes that fork at
genesis, so it has no counterpart of the `osaka_time` and `sei_amsterdam_time`
fields of sei-chain's `ChainConfig`.

`sei-chain/stakingcalls` runs seeded random calls to the staking precompile,
each followed by its block's EndBlock, through sei-chain's precompile directly.
Before some EndBlocks it empties an escrow or corrupts a queue, and puts the
state back after, so the vectors also cover EndBlock's failures.
Seth's `seth-gov` staking test replays them and compares each call's result,
logs, storage and balance changes, and each EndBlock's failures and changes.
`run.sh` skips them, and says so in its report, when the sei-chain checkout
does not have the staking API they use yet (`BlockContext.ClosingEpoch`); every
other case still runs.

```sh
SPECS_DIR=../specs parity/run.sh ../sei-chain [seed] [count]
```

The runner is copied into the sei-chain checkout and built against its
`go.mod`, so any sei-chain commit can be checked without changing sei-chain.
The `sei-chain parity` workflow runs nightly against sei-chain `main` and can
be started by hand with another branch, tag or commit.

## giga-testnet-0 replay

`giga/` replays live giga-testnet-0 blocks through Seth's compatibility mode.
`fetch.py` reads each block, its receipts and its prestate traces from a node's
EVM RPC; `seth-giga-replay` re-encodes the transactions, checks they reproduce
their hashes, runs the block from the traced pre-state, and compares gas used,
every receipt and the post-state of every account the block touched.

```sh
parity/giga/fetch.py https://giga-testnet-0-evm.prod.platform.sei.io 206300 206304 blocks
cargo run --release -p seth-giga-replay -- [--block-stm] blocks/*.json
```

The pre-state covers only what the block touched, so app hashes are not
compared.
