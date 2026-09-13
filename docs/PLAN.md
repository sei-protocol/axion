# Seth plan

Seth targets the Giga node protocol: Autobahn consensus, EVM-only execution of raw Ethereum transactions, and Giga storage with the FlatKV `evm` store and its lattice hash commitment. Every rule Seth implements comes from `sei-protocol/specs`. When a rule is missing there, the gap is reported to the specification, not filled from `sei-chain`.

Autobahn has no SIP. The specification marks its rules `TARGET [Giga]` and keeps them in `sips/giga-autobahn.md`. Tendermint consensus, its block and commit structures, and the Cosmos transaction envelope are `LEGACY [Giga]` and `LEGACY [SIP-3]`: Seth keeps them only for `pacific-1` history, behind a boundary that the active crates do not cross.

## Milestones

| Milestone | Status | Content | Specs dependency |
| --- | --- | --- | --- |
| M0 | done | Workspace, `seth-crypto` (chapter 01), Tendermint header hashes (chapter 02) in `seth-types`, conformance harness over `vectors/`, MemIAVL node hash isolated in `seth-legacy-memiavl`. | chapters 01 and 02 (specs PR #2, PR #6). |
| M1 | in progress | Execution core: `seth-evm-tx` (typed transaction decode, sender recovery, transaction hash), `seth-state-layout` (FlatKV `evm` key and value layout), `seth-lthash` (lattice hash accumulator behind `StoreCommitment`), Cosmos envelope isolated in `seth-legacy-cosmos`. Follow-ups: entry framing once the specification pins it, chapter 03 validity checks. | chapter 03 (specs PR #6); chapter 02 "Lattice state commitment" and the FlatKV key layout (specs PR pending). |
| M2 | planned | Re-execute EVM blocks against a FlatKV snapshot and match the `evm_lattice` root. | chapter 02 lattice section with vectors; the height at which `pacific-1` (v6.7) starts to append `evm_lattice` (chapter 02, 2.7.5 OPEN item). |
| M3 | planned | Autobahn block ingestion from a peer or validator once its wire format settles. | `sips/giga-autobahn.md` block, header, and P2P framing sections (`TARGET [Giga]`). |
| M4 | planned | Autobahn consensus participation. | `sips/giga-autobahn.md` consensus rules, validator set, and evidence. |
| M5 | planned | JSON-RPC surface. | chapter 07. |
| LEGACY | only if needed | Tendermint header and commit verification, Cosmos envelope decode for `pacific-1` history. Lives in `seth-legacy-*` crates; never built on further. | chapter 02 `LEGACY [Giga]` sections, chapter 05. |

## Boundaries

- Active crates: `seth-crypto`, `seth-types`, `seth-evm-tx`, `seth-state-layout`, `seth-lthash`.
- Legacy crates: `seth-legacy-memiavl`, `seth-legacy-cosmos`. Only `seth-conformance` depends on them.
- `StoreCommitment` in `seth-types` is the seam between the application hash and the storage engine. MemIAVL and the lattice hash are two implementations of it.
