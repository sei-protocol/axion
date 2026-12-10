> DRAFT — open placeholders remain

# Seth at N=40: ML-DSA-65 vs classical, four workloads

Every number here is **measured** unless it is marked *inferred*. Each knee is the highest offered rate at which all of its 3 repeats passed. Each step ran for 120 s.

## Results (knee in tx/s, measured; the first rate that failed is in brackets)

{{SUMMARY}}

The ratios in the second table are computed from the measured knees.

**Ranked findings**
1. **Switching to PQ without batching costs 67–76% of throughput.** ML-DSA-65 unbatched reaches 22–26k tx/s, against 80–90k tx/s for classical. Its failures are tail latency and liveness, not CPU: validators use about 180–320 of their 1,280 cores at the knee (measured), and each one sends 75–90 MB/s of lane proposals, because a transaction is 3,381 bytes against 110 bytes for classical (measured).
2. **With 98% batching, ML-DSA-65 beats classical on noop (1.94×), transfer (1.53×) and ERC20 (1.18×).** The limit then moves to execution: the `exec` pool takes 62–76% of v-0's samples, with BlockSTM `Block::run` as the top leaf (measured). The first failures include 93.3–98.7% of offered with p99 ≤ 1.41 s, and each has RPC refusals of the form "account limit exceeded: 1000 transactions not yet executed" (measured).
3. **80% batching recovers most of the classical rate:** 0.89–0.94× of classical on noop, transfer and ERC20 (80k against 85–90k).
4. **CLOB with ML-DSA-65 batching stops at 44k with either mix, against 80k for classical.** The maker accounts hit Seth's limit of 1,000 pending transactions per sender, and 41,592 (98% mix) and 121,483 (80% mix) transactions were refused at 48k (measured). *Inferred:* this is set by how the load is shaped (each maker sends 500 tx/s from one account), not by signature cost. Unbatched CLOB still reaches 26k.
5. **Classical tops out at 80–90k on all four workloads.** Above the knee, p50 stays near 0.5–0.9 s but p99 rises to 2.5–25 s, with no RPC refusals (measured). The limit is discussed below.
6. **Two liveness issues were found (NOT WITHIN the Immunefi policy, because Seth is not a listed asset):**
   - an executor that follows one validator stalls for 60 s when that validator is missing a lane block, which stalled the whole committee in 3 failed steps;
   - validators ran out of memory (OOM) at 48 GiB under unbatched load at 48k.

## Setup

- **Build:** every result cell records commit [152a8e2](https://github.com/sei-protocol/seth/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10) (`/data/bin/COMMIT`).
  - It is [PR 393](https://github.com/sei-protocol/seth/pull/393)'s head [74700b9](https://github.com/sei-protocol/seth/commit/74700b9089e9f3a7fc7b129678ad4150ca4f9b53) (ML-DSA-65 default for accounts and the committee hot key), with the Harbor harness, seth-pqload, TLS and the 40-validator cap merged in from `masih/1796492041-pq-transport`.
  - It also adds a native transfer workload, frame-pointer pprof ([21ba190](https://github.com/sei-protocol/seth/commit/21ba190335ca3328d8355a7acb94bda529b24cdf)) and a startup readiness gate ([152a8e2](https://github.com/sei-protocol/seth/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10)).
  - Binary sha256: seth-follow `627a6100…f7e4`, seth-pqload `c06a769f…df06`.
  - The per-tick committee vote batching (`SETH_VOTE_BATCH=tick`) is not in this build, so the committee signs every message on its own.
- **Branch:** `masih/1796757587-pq40-bench`. Raw JSON, logs and profiles are under `pq40/raw/<config>-<workload>/`.
- **Topology:** Harbor eu-central-1. 40 validators, each on its own c7i.8xlarge (32 vCPU; pod requests 28 CPU and 48 GiB, limited to 48 GiB). One follower on the same instance type, and the load generator (seth-pqload) on its own node. TLS transport. Each cell gets a fresh genesis. Load starts only after the follower and every validator serve road 10 or later.
- **Configs:**
  - classical: ed25519 committee, secp256k1 accounts.
  - ML-DSA-65: accounts are SIP-5 0x70 transactions; the committee uses ML-DSA-65 hot keys.
  - b98 / b80: 98% / 80% of the flow comes from maker accounts that each send 500 tx/s as same-sender 0x73 batches every 100 ms.
  - unb: every transaction is a single ML-DSA-65 SIP-5 transaction with its own signature (txs per signature = 1.00, measured).
- **Search:** a ladder of 16k, 32k, 48k, 64k, 80k, 100k, 125k, 150k, 175k, 200k… (unbatched used a lower cap), then bisection between the last pass and the first fail.
  - 3 repeats at the knee, and at least 1 failing run at the first rate above it.
  - A cell stops at its first failing step, so a backlog never carries into the next step.
  - A step that a crash cut short counts as a failure.
- **Pass:** a step passes only if all of these hold:
  - included ≥ 99% of offered;
  - p99 finality < 2 s;
  - AppHash agrees on all 40 validators and the follower;
  - the follower keeps up;
  - roads ≥ 295/min (300/min nominal, so no roads are lost).
- **Columns:**
  - "validator cores" is CPU summed over all 40 validators.
  - "MB/s written" is socket bytes written per validator (median of the 40 nodes).
  - "refused by RPC" counts transactions the validators' RPC refused.
  - Wire by stream is bytes sent per validator per second for each p2p message kind.
  - pprof is a 60 s CPU profile from Seth's pprof endpoint on v-0 and the follower, taken during a knee step.

## Knee repeats (3 runs each, median (min–max), measured)

{{REPEATS}}

## Limit at each knee

| config | what fails first (measured) | where the CPU goes at the knee (measured, v-0 pprof) | limit (*inferred* unless marked) |
|---|---|---|---|
| ML-DSA-65 98% | Included 98.6–98.7% at the first fail (transfer: 93.3%); p99 ≤ 1.41 s; refusals "1000 transactions not yet executed" plus "bad nonce" behind them | `exec` 62–75%, `Block::run` 31–48%; 469–564 cores across validators (≈12–14 of 32 per validator) | **Execution throughput.** The execution pool is capped at 16 threads (`EXEC_THREADS`, measured in code). Once a road takes longer to execute, makers sending 500 tx/s run into the 1,000-pending-per-sender limit (`MAX_SENDER_TXS`), and their refused nonces strand the rest of their batch. |
| ML-DSA-65 80% | Included 86.8–98.7% in the failing runs at 85k; up to 1.3M refusals; one follower-lag failure (transfer 85k); p99 2.1–2.6 s above the knee | noop/transfer/ERC20: `exec` 45–64% with ML-DSA verification 5–7% as a leaf, tokio 18–30% | **Execution and the per-sender limit, as for 98%**, with more account verification (4.6 txs per signature) and more lane-proposal bytes. noop, transfer and ERC20 all stop at 80k, which points to a shared limit rather than one per workload. |
| ML-DSA-65 unbatched | One repeat per first-fail rate breaks p99 (2.14–2.23 s), with no refusals. At 28k, ERC20 and CLOB stalled for 60 s (roads 102–131/min). At 48k, validators ran out of memory (OOM) at 48 GiB | tokio 34–52%, `exec` 26–43%; ML-DSA-65 verify is the top leaf at 10.5–13.5%, then SHA-3/Keccak; 180–317 cores across validators | **Tail latency and liveness, not CPU.** Lane proposals are 70–73% of bytes sent (75–90 MB/s per validator) because transactions are 3.4 KB. Measured: written bytes per validator scale with tx/s (108–123 MB/s at the knee). The memory growth at 48k and the p99 tail track that byte volume (*inferred*). The stalls are a separate measured defect (see below). |
| classical | noop/transfer 100k: included 91.8% / 92.8%, p99 19.8 s / 15.6 s. ERC20 90k and CLOB 85k: 1 of 2 runs failed, with p99 2.5 s / 10.5 s. p50 stays ≈0.5–0.7 s, and there are no refusals | `recover` 40–53% (secp256k1 ECDSA recovery as the top leaves), tokio 20–34%; account recovery uses 3.2 cores per validator out of an 8-thread pool | {{CLS_LIMIT}} |
| CLOB, all PQ mixes | Batched: refusals "1000 transactions not yet executed" (41,592 at b98 48k, 121,483 at b80 48k) while included stays at 97.2–98.7% | `exec` 73–75%, `Block::run` 26–31%, `Memory::validate` 13–15% (BlockSTM conflict validation, which is higher than in the other workloads) | **Contention on the shared order book plus the per-sender limit.** CLOB transactions conflict on shared book state, so BlockSTM re-validates more (`Memory::validate` is 13–15% here against 2–6% elsewhere, measured), roads execute more slowly, and makers reach 1,000 pending sooner. |

**Committee cost (measured, ML-DSA-65):** about 59 signs/s and 2,330 verifies/s per validator at 0.19 ms and 0.06 ms each. That is about 0.15 cores per validator, which is negligible. ML-DSA-65 app QCs cost about 18 MB/s per validator on the wire, against 1 MB/s for classical (wire by stream, measured).

## Comparison with the earlier single runs

These are different builds and schemes, and those were single 60 s runs.
- **Earlier ML-DSA-87:** 99,125 of 100,000 tx/s, p50/p99 486/617 ms, at 98% maker load ([48017ef](https://github.com/sei-protocol/seth/commit/48017ef), [8a4d9c4](https://github.com/sei-protocol/seth/commit/8a4d9c4)).
- **This build, ML-DSA-65 at 98%:** noop passes 3 of 3 up to 175k, and its knee p99 is 1.02–1.15 s.
- **Why the p99 differs:** the earlier build batched committee votes per tick, and this one does not.

## Follow-up tests (after the matrix)

{{EXTRAS_PROSE}}

{{EXTRAS}}

## Failed and odd steps (all kept, none counted as a pass)

| step | what happened (measured) | cause | class |
|---|---|---|---|
| unbatched ERC20 28k (repeat 2), unbatched CLOB 28k (repeat 2), b80 transfer 100k | Included 11,958, 9,329 and 44,441 tx/s; roads 131, 102 and 134/min; a 60 s stall | 23 of 40 executors read roads from v-1 (v-0 refused connections at start). v-1 held back road 1687 / 1626 ("not served: a lane block in it is missing"), so 23 validators had no road to vote an AppQC on, and only 18 could vote, below the quorum of 27. Without that AppQC, propose backpressure (room=0) stopped every leader. After 60 s ("no road for a minute") the executors moved to v-2 and roads resumed. Why v-1 lacked the lane block is **not proven** (*inferred:* serving 23 readers delays its own fetch). | Seth liveness weakness; NOT WITHIN Immunefi (Seth is not a listed asset) |
| unbatched noop 32k (1 of 3) | Included 24,115, roads 227/min | The same leader-does-not-propose pattern, from kept logs | as above |
| unbatched noop / transfer 48k | Included 19,320 tx/s, p99 120 s; 11 validators OOM-killed at 48 GiB, and the transfer cell crashed | Memory at 48k unbatched | Capacity (memory); counted as failed |
| b80 transfer 85k (1 of 2) | Follower 9 roads behind, 145,950 refused | Load above the knee | Normal failure |
| b80 ERC20 85k (1 of 3) | Included 73,800, 1,317,150 refused | A cascade of per-sender limits | Normal failure |
| unbatched noop 24k (1 of 3), unbatched transfer 28k (1 of 2) | p99 2.14 s / 2.23 s; nothing else wrong, no node warnings | Tail latency just above the knee | Normal failure; rerun below |
| classical CLOB 85k / 90k / 100k | p99 10.5 / 24.8 / 19.2 s; follower 45 behind at 100k | Above the classical knee | Normal failure |
| x-cls-noop-acc8k (first try) | Every node halted at road 1: "committee signed app hash d5a9e70b…, Seth computed b82e08a9…" | A harness bug. The split-loader script exited before stopping its network, and every cell's validators have the same keys, so the old network (at road 41) sent its road-1 AppQC into the new one. Seth's check did what it should. Fixed in [28bc035](https://github.com/sei-protocol/seth/commit/28bc035c953abf06089a8b9c7cc51babb14afb37); the logs from all 41 nodes are in `pq40/raw/extras/divergence/`. | Harness (invalid cell, rerun) |
| Not counted at all | Matrix starts before [152a8e2](https://github.com/sei-protocol/seth/commit/152a8e27001a9b92cab61fb5ff0b93be5ccece10): a pprof segfault on the old build, and load sent before SIP-5 was active ("unsupported transaction type 112") | Fixed in the build; that data is kept as a cross-check only | Invalid, `pq40/raw/build-7c4cf5d`, `pq40/raw/startup-race` |

No AppHash divergence happened in any measured step: `app_hash_agreement` is true in every step of every cell (measured).

## Per-scenario tables

Each "pass" column counts every run at that rate, in run order, including crashed steps. The "failed on" column lists the criteria each failing run broke.

{{TABLES}}
