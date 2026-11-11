# Plan

Seth implements the Giga protocol of `sei-protocol/specs`: Autobahn consensus, canonical ordering, EVM-only execution, and FlatKV state. There is no Tendermint, Cosmos, or pre-Giga history support.

## Crates

| Crate | Content | Specs |
| --- | --- | --- |
| `seth-crypto` | Keccak-256, SHA-256, address derivation | chapter 01 |
| `seth-evm-tx` | EIP-2718 decoding and sender recovery | chapter 03 §3.1 |
| `seth-ordering` | canonical ordering of one ordering batch | chapter 03 §3.2 |
| `seth-engine` | the engine interface and the sequential reference engine | chapter 03 §3.4 to §3.6 |
| `seth-blockstm` | Block-STM parallel engine; equals the sequential engine | chapter 03 §3.4 |
| `seth-node` | single-node devnet: genesis, mempool, SIP-6 block production, block log | chapter 03 §3.2 |
| `seth-executor` | block validity, receipts and the FlatKV apply around an engine | chapter 03 §3.3 to §3.8 |
| `seth-state-layout` | FlatKV keys | chapter 02 §2.5.2 |
| `seth-lthash` | lattice accumulator and state hash | chapter 02 §2.5.1 |
| `seth-types` | `BlockContext`, `OrderedBlock`, `BlockSource` | chapter 03 §3.9 |
| `seth-conformance` | runs every vector of the specs | `vectors/` |

## Milestones

| Milestone | Status | Content |
| --- | --- | --- |
| M1 | delivered | Execution core, ordering, and state hash, passing the specs vectors. |
| M2 | planned | Autobahn front-end: verify lane blocks, QCs, and road blocks (chapter 02 §2.1 to §2.4) and feed `BlockSource`. |
| M3 | planned | Application hash and AppQC (chapter 02 §2.6) once its bytes have vectors. |
| M4 | planned | Follow a Giga testnet end to end. |

## Open

Every `OPEN` of the specs chapters is open here. Seth does not guess: it implements a rule when the specs fix it and the vectors cover it.
