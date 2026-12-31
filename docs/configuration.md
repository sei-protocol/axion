# Configuration

`axion` is configured through a layered model with strict precedence:

`CLI flags > AXION_* environment variables > axion.toml > built-in defaults`

`axion.toml` uses strict schema validation (`deny_unknown_fields`); unknown keys, malformed environment variables, or invalid genesis files fail with exit code `3`. Run `axion config show` to print the effective resolved configuration and `axion config validate` to check a configuration before starting a node.

## Home directory and subcommands

Passing `--home <dir>` (or `AXION_HOME=<dir>`) defaults paths to:

- `<home>/axion.toml`
- `<home>/genesis.json`
- `<home>/data`
- `<home>/keys/node.pem` and `<home>/keys/validator.pem`

`axion init --home <dir> --role validator|rpc|archive` scaffolds a home directory with keys, a native `genesis.json` template, and a valid `axion.toml`.

Key subcommands:

- `axion node --role validator|rpc|archive` — run the Axion node.
- `axion dev` — run a single-node devnet without consensus.
- `axion config show|validate` — inspect or validate effective configuration.
- `axion genesis validate|hash` — validate or hash a native `genesis.json`.
- `axion key gen|show|pubkey|hot-pubkey|import-seid|cert` — manage PKCS#8 PEM keys (and PQ hot-key certs when built with `--features pq`).
- `axion db inspect|prune` — inspect tip/history/disk usage or prune offline history.
- `axion snapshot inspect|restore|import` — inspect chapter 04 state-sync manifests, restore snapshots, or import FlatKV dumps.
- `axion status` — probe `/healthz`, `/readyz`, `/metrics`, and optional JSON-RPC.
- `axion completions <shell>` and `axion man --out-dir <dir>` — generate shell completions and man pages.

## Staking rewards at genesis

On a new Giga chain with `evm_governance` and `evm_staking`, add
`evm_distribution` to the top level of `genesis.json` to enable the
distribution precompile at `0x1007`. Omit the field to leave distribution
disabled. Adding it changes the genesis hash. This setting cannot migrate a
running staking chain or initialise rewards through a governance proposal.

The following fragment releases one SEI over a day. Replace the example DAO
address and dates with the network's values.

```json
{
  "evm_distribution": {
    "dao_address": "0x00000000000000000000000000000000000da0da",
    "withdraw_addr_enabled": true,
    "token_release_schedule": [
      {
        "start_time": "2027-01-01T00:00:00Z",
        "end_time": "2027-01-02T00:00:00Z",
        "amount": "0xde0b6b3a7640000"
      }
    ]
  }
}
```

Use a nonzero DAO address distinct from the fee collector and all protocol
escrows, both at genesis and in governance updates. Immediate settlement
checks only for zero. Deferred settlement also rejects the collector and
protocol escrows. Choosing an escrow mixes DAO funds with the balance
backing outstanding claims.

If the DAO is the fee collector, default accounting includes retained base
fees in the next tip split. With immediate tracked settlement, base fees,
the DAO tip share and allocation dust stay in the collector outside the tip
counter. Later settlements cannot recover those funds, even after governance
corrects the DAO address.

Delegators may set a withdrawal address by default. Omit the schedule for
fee-only rewards. A schedule holds at most 64 ordered, non-overlapping
periods with RFC 3339 timestamps and hex amounts in wei.
Periods that ended before the first block are skipped. A period already in
progress releases its full amount over the remaining time.

Leave room for fees when sizing releases. One epoch close can cross several
periods. With immediate settlement their combined mint plus the epoch tips
must fit in 256 bits. With deferred settlement the mint plus the reward
share of tips must fit. Every recipient must have room for its credit.
The mint cursor rolls back on failure, so retrying the same block cannot
resolve an overflow.

Each block credits base fees to the DAO fixed for the epoch. Governance
changes to the address take effect for the following epoch. The collector
remains the block coinbase. Neither crediting the DAO nor distributing
rewards calls the recipient's code.

### Fee accounting

The optional `evm_distribution.track_collected_fees` boolean selects how
Axion measures tips. Choose it at genesis. Changing it changes the genesis
hash and is incompatible with stores and distribution snapshots from the
other mode.

- **Omitted or false** preserves sei-chain behaviour. At epoch close the
  entire collector balance after base fees counts as tips, including direct
  transfers. Use this setting for networks shared with sei-chain.
- **True** enables Axion's receipt-based accounting. Each executed
  transaction contributes its final gas used after refunds times the
  difference between its effective gas price and the block base fee.
  Charged reverts count. Refusals and discarded duplicates contribute
  nothing. Direct transfers and the opening collector balance remain in
  the collector, outside the split.

For a standalone validator, choose one build and a matching native genesis.
These commands keep the binaries in separate target directories.

```sh
cargo build --locked --release -p axion-follow --bin axion --features legacy-fees --target-dir target/legacy
cargo build --locked --release -p axion-follow --bin axion --features weighted-fees --target-dir target/weighted
```

| Build | Accepted rules when `evm_distribution` is configured |
| --- | --- |
| `legacy-fees` | Original collector sweep and immediate settlement. Omit `track_collected_fees` or set it to false. Omit `settlement_offset`, `production_window` and `participation`. |
| `weighted-fees` | [Weighted participation](#weighted-participation) with receipt tracking, a production window, deferred settlement and explicit weights and grace period. |
| Neither flag | All valid genesis profiles, including intermediate tracked modes. |
| Both flags | Reject distribution at genesis because the two restrictions conflict. |

Check the selected flags with `axion --version` and run
`axion genesis validate <genesis.json>` with the same binary. A build
restriction never rewrites genesis or chooses the weights. Incompatible
rules fail before a store opens. Networks without `evm_distribution` have
no fee split and remain usable in every build.

Use a fresh home and data directory for each mode. Start a validator with
`axion node`. The lightweight `axion dev` block producer only imports the
EVM allocation and chain parameters from a native genesis.

At epoch close, the DAO receives half of the aggregate tips rounded down.
For example, 41 one-wei tips give the DAO 20 wei and leave 21 wei for
rewards. The scheduled release joins the reward share once. Unless a
settlement offset is set, both modes allocate by bonded voting power at
this close, before pending staking changes. Rounding dust goes to the DAO.

**Tracked mode halts the node on a settlement error.** Insufficient
collector funds or a missing reward record for even one bonded validator
will stop execution. The balances, reward records and mint cursor roll
back together so two epochs cannot share a pool. Restarting from the same
state repeats the failure. A fault in committed state requires a coordinated
fix before the chain can advance.

### Deferred rewards

An Axion-only genesis can set `evm_distribution.settlement_offset` together
with `track_collected_fees` set to `true`. The offset must be an integer
from zero through `epoch.epoch_length - 1`. Omit it for immediate settlement.
Zero selects the first road of the **next** epoch. Changing the offset
changes the genesis hash and invalidates stores and snapshots from the old
configuration.

Each epoch starts with a snapshot of the bonded operators, exact stake in
wei, total delegation shares and commission rates. Epoch zero uses the
genesis validators because staking installs its first bonded set at the
end of the first road.
All validators receive full participation credit in this mode. There is
no evidence scoring yet.

At close, the DAO receives its tip share. The remaining tips and scheduled
release go to a separate pending escrow. Direct deposits do not increase
the pool. For a closing road
numbered 999 and an offset of 4, settlement runs before the transactions
of road 1004, regardless of execution lag. A settlement on the last road
finishes before that road can close the next pool.

Settlement credits each validator with the pool times its source stake
divided by total source stake, rounded down once. Remainders go to the
source DAO. The existing F1 commission and delegation rules then apply.
Only settled funds can be withdrawn. A change at the boundary preserves
the first pre-change stake, including zero for a new position. Unchanged
positions use the cumulative F1 ratio. If a slash intervenes, the source
increment is recorded separately and uses the frozen share exchange rate.
This accounting is tested with synthetic events. Axion does not yet produce
slash events. A withdrawal while payment is pending leaves the source
entitlement intact.

An exited owner can still use `rewards(address)` and
`withdrawDelegationRewards(address)` with the original operator, even
after validator removal. Later stake changes collect matured claims
automatically. Once the last changed position with positive source stake
is collected, any dust from rounding those individual F1 claims goes to
that epoch's DAO. New entrants cannot delay the transfer. Staking's
projected committee updates never pay rewards.

On networks with `production_window` set at genesis, the distribution
precompile exposes `exitedRewardValidators(address,bytes)`, returning
`(address[],bytes)`. Older deferred networks still treat this selector
as unknown so replay preserves their original behaviour.
Start with an empty key. Each page scans at most 100 checkpoints, omitting
live delegations. Pass the returned key back unchanged until it is empty,
even if a page contains no operators. As with staking, mutations can reorder
the set. Restart pagination after withdrawals or stake changes. Use
`delegationRewards(address,address)` to quote each operator individually.
The existing `rewards(address)` still requests the full list.

### Lane production

Set `evm_distribution.production_window` to a positive number of roads to
track production on a deferred network. Omit the field to keep production
tracking and idle sealing disabled. The setting is part of the genesis
hash and store identity. For example, with an epoch of five roads and a
window of two, the opportunities cover roads 1–2, 3–4 and 5 of each epoch.
If governance changes the epoch length, windows start at the first road
of each registered epoch. A vote delivered after a boundary still uses
the committee that served its source road.

At the start of the epoch, the serving committee must match the frozen
staking keys. The verified road header supplies the canonical lane ranges.
A lane whose prefix advances earns at most one credit in a window, including
when the new block has no transactions. Repeating a frontier earns nothing.
Every window counts even if all lanes are quiet. The signer set of a local
certificate has no effect. Axion retains the counters in application state
through settlement and clears them with the source snapshot.

An idle validator can seal an empty lane block on its scheduled turn.
For a window of `L` roads, the earliest road has zero-based offset
`committee_rank % max(1, L - 1)` using the zero-based rank. This leaves
one road for inclusion when possible. A single-road window has no such
margin. Existing signing, capacity and availability checks apply.
The validator skips a new idle seal while a lane block awaits inclusion
or after its lane has advanced in that window. If it cannot reconstruct
the start of a window after catch-up, it skips the idle retry.

With `participation` omitted, production tracking leaves every validator
on full participation credit at settlement.

### Weighted participation

For a new Axion network, set `evm_distribution.participation` alongside
`track_collected_fees: true`, a positive `production_window` and a
`settlement_offset`. An illustrative value for the participation object is

```json
{"activity_weights": [2, 3, 5], "evidence_grace": 12}
```

The three positive integer weights apply to production, consensus and
execution in that order. There are no default weights or deadlines. Set
`1 <= evidence_grace <= 256` and
`evidence_grace <= settlement_offset < epoch_length`. A `legacy-fees` build
rejects this genesis. Enabling scoring changes the genesis hash, wire
traffic and state transitions. All nodes must agree from genesis.

Each source road supplies one opportunity apiece for consensus and execution.
Votes must appear in committed lane payloads from the following road through
the source road plus the grace period, inclusive. Each record contains the
original signed vote and a second signature binding it to this genesis.

* Commit votes must match the canonical header. Votes accumulate across
  payloads by view. Each view needs CommitQC voting power from the source
  committee in these records. Even a valid local QC cannot fill a gap.
  Each signer can earn one credit across the qualifying views. The first
  three distinct valid views per signer are retained.
* An app vote must match the canonical post-state hash of the source road.
  It earns individual credit even without an AppQC. Execution waits for the
  parent hash before planning the next road on these networks.

At expiry the chain folds the votes into source-epoch counters. At settlement
it multiplies the pool by the frozen stake share and the weighted mean of
the three completion fractions, rounding down once per validator. Missed
credit and rounding remainders go to the configured DAO. Neither increases
any other validator's share.

Each lane can contribute up to eight records and 288 KiB per road, with a
96 KiB limit per record. The validator reserves capacity for public relay
and can publish evidence without transactions. On a participating validator,
call `sei_getRewardEvidence` with a road as a hex quantity (for example,
`["0x2a"]`) to retrieve its signed records. Pass each returned hex string as
the sole argument to `sei_submitRewardEvidence` on a serving validator,
in the returned order. When available, the app vote comes first and the
commit from the locally certified view precedes other commit views.
This allows relay after a committee change. Each validator queues up to
256 public records, with at most four waiting per source signer across all
roads. Packing or expiry releases those slots. Admission is fee-free and
does not guarantee inclusion. Unsealed queues are local and volatile.
Only evidence in committed payloads affects rewards.

Snapshot proofs include every certified lane block, including records
beyond the scoring budget. A valid multi-block cut can exceed the 46 MiB
proof limit. In that case the node skips that snapshot and keeps the prior
one. The limit does not affect road validity or credit.

See [Reward validation](reward-validation.md) for accounting and recovery
tests and for commands to measure evidence size, signing, verification
and inclusion delay.

## Node roles

`--role` (or `[node].role` in `axion.toml`) checks a node's configuration and sets how much block history it keeps:

| Role | History | Rules |
| --- | --- | --- |
| `validator` | 1,024 roads by default | Needs validator key and addresses. Takes no `--forward`. |
| `rpc` | 4,320,000 roads by default | Takes no validator flags. |
| `archive` | Every road | Takes no validator flags. |

History means blocks and receipts. Every role answers state queries, such as `eth_call` and `eth_getBalance`, only at the latest block.

## `axion node` flags and `axion.toml`

Every runtime flag on `axion node` corresponds to a typed key in `axion.toml` (`[node]`, `[p2p]`, `[[p2p.peers]]`, `[rpc]`, `[metrics]`, `[storage]`, `[validator]`, `[runtime]`, `[upgrades]`, `[log]`, and `[pq]` with `--features pq`). Run `axion node --help` for the complete flag reference.

Common flags:

| Flag | Default | Effect |
| --- | --- | --- |
| `--genesis FILE` | `<home>/genesis.json` | Native Axion `genesis.json`. |
| `--data DIR` | `<home>/data` | Keeps state and history across restarts. |
| `--node-key FILE` | `<home>/keys/node.pem` | PKCS#8 PEM node identity key. |
| `--peer host:port` | `[[p2p.peers]]` in `axion.toml` | Follow a single validator peer address. |
| `--rpc host:port` | off | Serves Ethereum JSON-RPC over HTTP and WebSocket. |
| `--forward URL` | off | Forwards write JSON-RPC methods (`eth_sendRawTransaction`). |
| `--metrics host:port` | off | Serves Prometheus metrics and health probes. |
| `--role validator\|rpc\|archive` | none | Enforces role invariants and sets default history retention (omitting skips role checks). |
| `--history ROADS\|all\|none` | 4,320,000 roads (1,024 for `validator`, `all` for `archive`) | Block history retention (`all`, `none`, or positive road count). |
| `--store redb\|changelog` | `redb` | State storage backend. |
| `--state-sync-dir DIR`, `--snapshot-every N` | off | Chapter 04 state-sync snapshot production. |
| `--receipts-mib N` | 256 | Memory budget for cached `eth_getBlockReceipts` answers. |
| `--max-simulations N` | `runtime.cpus` | Concurrent `eth_call` / `eth_estimateGas` simulations. |
| `--min-free-gib N` | 10 | Warns at startup when `--data` has less free space (`0` disables). |
| `--sequential` | off | Executes with sequential revm instead of Block-STM. |
| `--cpu-profile` | off | Serves CPU profiles on `/debug/pprof/profile` to loopback callers. |

Validator flags (for `--role validator`): `--validator-key`, `--validator-listen`, `--validator-addr`, `--evm-rpc`, `--tick-ms` (default 50), `--mempool-txs` (default 10,000), `--served-mib` (4096), `--served-roads` (65,536), and `--served-disk-gib` (32).

With `--features pq`, the optional [validator hot key settings](pq-operations.md#choose-the-validators-signing-keys) in `[validator.hot_keys]` map scheme names to local PKCS#8 PEM paths. Public certificates remain in `[pq.hot_certs]` or `[pq].hot_certs_dir`.

State-sync snapshots select multiples of `--snapshot-every` and skip the
last road of each registered epoch. Check the interval when changing the
epoch length. For example, if two-road epochs start at road 7, an interval
of two selects only closing roads and produces no new snapshots while
that schedule holds.

Offline restore and import live under `axion snapshot restore <path>` and `axion snapshot import <dump> --app-hash <hex> --block-hash <hex>`. The dump does not carry its road's block hash, so the import trusts `--block-hash` as given. The next road uses it as its parent hash, and a wrong one makes the node's app hash differ from its peers.

A data directory saved before `block_info` rows replaced the cursor row does not open. Start from an empty directory, or import or restore a current snapshot into one.

## Environment variables

`AXION_CPUS` sets the CPU budget that sizes every thread pool. Set it in a container that has a CPU request but no CPU limit. `TOKIO_WORKER_THREADS`, `RAYON_NUM_THREADS`, `AXION_SEAL_THREADS`, and `AXION_RECOVER_THREADS` each override one pool.

`AXION_HOME` and `AXION_CONFIG` set default home and config paths. `AXION_LOG_LEVEL` and `AXION_LOG_FORMAT` (`text` or `json`) configure logging; `RUST_LOG` overrides the tracing filter (validated by `axion config validate`).

`AXION_TRANSPORT` and `AXION_TLS_SIG_ALG` configure the optional post-quantum TLS 1.3 peer transport; see [Peer transport](pq-operations.md#peer-transport). `AXION_SLH_SIGN_THREADS` sets the SLH-DSA signing pool on `--features pq` builds.

At build time, `GIT_SHA` sets the commit reported by `axion --version` and the `axion_build_info` metric.

## Optional Linux CPU pinning

Build with `cargo build --locked --release -p axion-follow --bin axion --features cpu-pinning`. Add the feature to any other features you use. For example, a PQ Sedna validator uses `--features pq,sedna,cpu-pinning`.

For `axion node`, pass `--cpu-affinity 2,4-6` or set `AXION_CPU_AFFINITY=2,4-6`. The flag overrides the environment variable. Use decimal Linux logical CPU IDs and inclusive ranges separated by commas without spaces. Omit both to keep the launcher's placement, even in a build with the feature.

The main thread applies the mask before starting workers. All workers inherit the same set and the scheduler can move them within it. This does not reserve CPUs. Automatic pool sizing observes the new mask. Explicit thread counts such as `AXION_CPUS` and `TOKIO_WORKER_THREADS` still apply.

Check `Cpus_allowed_list` in `/proc/self/status` inside the container or launcher. Every requested CPU must be in the inherited set. The current Linux implementation uses a fixed mask of 1,024 CPU IDs (0 to 1,023). If the kernel requires a wider mask, even a request for a low CPU ID fails. Leave the option unset and use an external launcher on those hosts. An explicit request also fails on an invalid mask, a partial kernel result, a platform other than Linux or a build without the feature.

## Docker

The Docker image contains `/usr/bin/axion` as its entrypoint. To follow the [local network](../README.md#quick-start) on Linux:

```sh
docker build -t axion .
docker run --network host \
  -v "$PWD/localnet/axion.toml:/etc/axion/axion.toml:ro" \
  -v "$PWD/localnet/genesis.json:/etc/axion/genesis.json:ro" \
  -v axion-data:/data \
  axion --config /etc/axion/axion.toml node --role rpc \
  --genesis /etc/axion/genesis.json --data /data --metrics 127.0.0.1:9464
```

## Metrics and health

With `--metrics host:port`, the node serves Prometheus metrics on `/metrics`. Metrics starting with `axion_` cover sync, execution, storage, RPC, and CPU time per thread pool. A validator also exports `axion_validator_*` metrics for consensus, lanes, and peers. `axion_latency_seconds` is the execution-finality histogram used for Giga SLOs.

The same port serves `/healthz` (`ok` while running) and `/readyz` (`ready` while in sync, `503 syncing` otherwise). With `--cpu-profile`, `/debug/pprof/profile?seconds=N` returns a frame-pointer CPU profile to loopback callers. Build with frame pointers for fuller stacks:

```sh
RUSTFLAGS="-C force-frame-pointers=yes" CFLAGS="-fno-omit-frame-pointer" cargo build --locked --profile profiling -p axion-follow --bin axion
```
