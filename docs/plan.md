# Plan

Axion implements the Giga protocol of `sei-protocol/specs`: Autobahn consensus, canonical ordering, EVM-only execution, and FlatKV state. There is no Tendermint, Cosmos, or pre-Giga history support. [architecture.md](architecture.md) lists the crates.

## Milestones

| Milestone | Status | Content | Where |
| --- | --- | --- | --- |
| M1 | done | Execution core, ordering and state hash, passing the specs vectors | `axion-executor`, `axion-ordering`, `axion-lthash`, `axion-conformance` |
| M2 | done | Autobahn front-end: verify lane blocks, QCs and roads and sync them from a validator | `axion-p2p`, `axion-follow` |
| M3 | done | AppHash and AppQC: compute the AppHash of every road and check it against the AppQC | `axion-giga`, `axion-follow` |
| M4 | done | Follow a Giga network from genesis and serve Ethereum JSON-RPC | `axion-follow`, `axion-rpc` |
| M5 | done | Take part in the committee: consensus, lanes, mempool, app votes | `axion-validator` |
| M6 | open | Follow an epoch that changes the committee's lanes; a member stops there today (`axion-validator/src/node.rs`) | `axion-validator` |

## Deviations

To follow a Giga network that sei-chain runs, Axion runs a compatibility mode that differs from the specification. `axion-follow` no longer follows giga-testnet-0, which started without an `evm_alloc` and relied on a 2^200 wei balance for every account with no state; only the parity harness, the bench and the executor tests still replay its roads. `crates/axion-giga/src/lib.rs` lists every deviation; each is deleted once sei-chain matches the specification.

## Open

Every `OPEN` of the specs chapters is open here. Axion implements a rule when the specs fix it and the vectors cover it, or, in the compatibility mode, when sei-chain does it and parity covers it.
