# Seth plan

Seth has one pure-Giga execution core. It accepts `OrderedBlock` values and
produces `{evm_lattice, receipts}`:

```text
seth-evm-tx → executor → seth-state-layout/seth-lthash → receipts/RPC
```

Two consensus front-ends implement `BlockSource`: `seth-legacy-tendermint`
plus `seth-legacy-cosmos` for pacific-1 history, and the future
`seth-autobahn` front-end. Era differences are `RuleSet` data, not alternate
execution cores.

The verified-from height is the first height after all three FlatKV migration
stages. Its exact value is OPEN in specs chapter 02 and chapter 08. Earlier
history MAY be followed when the network supplies every store root; Seth does
not recompute those roots. MemIAVL has no active engine. `StoreCommitment` is
the storage-commitment seam.

## Milestones

| Milestone | Status | Content | Specs dependency |
| --- | --- | --- | --- |
| M0 | done | Workspace, chapter 01 cryptography, legacy chapter 02 hashing, transaction envelopes, and conformance vectors. | chapters 01 and 02 |
| M1 | delivered by `seth-executor` | EVM-only execution core: revm over the FlatKV layout, with both `RuleSet` values as data. | chapter 03; chapter 02 §§2.7.6–2.7.7 |
| M2 | planned | Load a FlatKV snapshot at the verified-from height and commit `evm_lattice`. | Snapshot format and migration height are OPEN in chapters 02 and 08. |
| M2b | planned | Legacy Tendermint front-end: follow headers and commits, unwrap envelopes, and accept supplied non-EVM store roots. | chapter 02 `LEGACY [Giga]`; chapter 05 |
| M3 | planned | Autobahn front-end. | Autobahn wire format must settle. |
| M4 | planned | Consensus participation. | Autobahn consensus, validator set, and evidence rules must settle. |
| M5 | planned | RPC surface. | chapter 07; first Giga surface is tracked below. |

M1 executes ordered raw Ethereum blocks over FlatKV and returns receipts and
the `evm_lattice` checksum. It does not support `RuleSet::LEGACY`, the Sei
SSTORE gas override, custom Sei precompiles, or blob transactions. Generated
reference vectors cross-check the executor.

The first Giga RPC surface tracked from `sei-chain` is
`eth_sendRawTransaction` forwarding and `eth_getBalance` for latest, safe,
finalized, and pending only. Historical selectors are rejected. This is from
sei-chain PR #4140 and remains OPEN.

## Boundaries

- Active crates: `seth-crypto`, `seth-types`, `seth-evm-tx`, `seth-state-layout`, `seth-lthash`.
- Legacy crates: `seth-legacy-tendermint`, `seth-legacy-cosmos`, `seth-legacy-memiavl`. Only `seth-conformance` and a legacy front-end may depend on them.
- `OrderedBlock`, `BlockContext`, `BlockSource`, and `RuleSet` in `seth-types` are the boundary of chapter 03 §3.10.9. Front-ends fill them; they do not define them.
- `StoreCommitment` in `seth-types` is the seam between the application hash and the storage engine.

## Pure-Giga switch

Add `seth-autobahn`, then delete the `seth-legacy-*` crates and
`RuleSet::LEGACY`.
