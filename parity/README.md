# sei-chain parity

Checks that Axion and sei-chain's `giga/evmonly` executor produce the same
result for the same block and pre-state: block validity, gas used, every
receipt field, and the full post-state.

`sei-chain/` is a Go runner that executes the specs execution vectors and
seeded random blocks through sei-chain and writes each case with its output.
`axion/` runs the same cases through `axion-executor`, once with each engine, and
prints every field that differs. Half of the random blocks are given as the
transactions of the lane blocks, so both clients put them in canonical order; the
other blocks are given already ordered. Random blocks also hold transactions that
do not decode, which both must drop, and transactions with a fee above 128 bits.
The `g2` profile leaves both kinds out, since that release rejects the whole block.

The runner also generates chains that run EVM-only staking with
`evm_governance` and `evm_staking`. Each block of a chain is a case whose
pre-state is the post-state of the block before it, and whose context gives the
consensus epoch the block is in and the one it closes. The runner builds the
custom precompiles from its sei-chain fixture and emits an equivalent
Axion-native `genesis.json` alongside it, so the chains cover staking's genesis
at the first block, its place in the begin- and end-block order, and its epoch
snapshots. The runner is built under `sei-tendermint/internal` for that, since
the node's registry is internal to sei-tendermint. The fixture uses equal voter
weights; it does not test stake-weighted governance or full application hashes.

On `main`, every other staking chain also enables `evm_distribution` and
uses the fee collector as coinbase. Transactions pay a 1 gwei base fee and
a 2 gwei tip. These chains alternate between two scheduled releases with a
gap and tips alone. A funded account delegates to two validators, queries
rewards and submits a withdrawal that fails on its second validator. The
following block must pay both rewards. The comparison covers the DAO,
collector and escrow balances, the delegator's payout, logs and reward
records. The minting chains redirect payouts, while the others disable
withdraw-address changes. The `g2` profile keeps all chains staking-only.

Every case runs under Sei Amsterdam (`sei-amsterdam`). Axion fixes that fork at
genesis, so it has no counterpart of the `osaka_time` and `sei_amsterdam_time`
fields of sei-chain's `ChainConfig`.

`sei-chain/stakingcalls` runs seeded random calls to the staking precompile,
each followed by its block's EndBlock, through sei-chain's precompile directly.
Before some EndBlocks it empties an escrow or corrupts a queue, and puts the
state back after, so the vectors also cover EndBlock's failures.
Axion's `axion-gov` staking test replays them and compares each call's result,
logs, storage and balance changes, and each EndBlock's failures and changes.
The default profile targets sei-chain `main`. Select `g2` for
`release/giga-testnet/g2` and revisions with its older Go API.

```sh
SPECS_DIR=../specs parity/run.sh ../sei-chain [seed] [count]
SEI_CHAIN_PROFILE=g2 SPECS_DIR=../specs parity/run.sh ../sei-chain-g2 1494 500
```

The script uses Python 3 to build a Go overlay. Go compiles the runner against
the checkout's `go.mod` without copying files into it. The `sei-chain parity`
workflow runs nightly against `main`. For a manual run, select both the
revision and its API profile.

The profile only changes the Go runner. On `g2` it skips generating validator
creation and edits, which that ABI lacks. Differences in staking gas, validator
query results and `evm_alloc` validation still fail the run. The direct call
test stops at its first mismatch.

## giga-testnet-0 replay

`giga/` replays live giga-testnet-0 blocks through Axion's compatibility mode.
`fetch.py` reads each block, its receipts and its prestate traces from a node's
EVM RPC; `axion-giga-replay` re-encodes the transactions, checks they reproduce
their hashes, runs the block from the traced pre-state, and compares gas used,
every receipt and the post-state of every account the block touched.

```sh
parity/giga/fetch.py https://giga-testnet-0-evm.prod.platform.sei.io 206300 206304 blocks
cargo run --release -p axion-giga-replay -- [--block-stm] blocks/*.json
```

The pre-state covers only what the block touched, so app hashes are not
compared.
