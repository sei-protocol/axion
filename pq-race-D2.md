# pq-race-D2: session MAC with delayed key disclosure (Design D2)

Branch: `masih/1796422658-pq-d2-poc` in sei-protocol/seth (no PR), raced at `1e7121d`, based on Team B's
`masih/1796411454-pq-mac-poc` at `dcc1a4a` (first cut from `8296480`, then merged).
Every number below is marked **measured** (this VM: 8 cores, all nodes and the load
generator on one machine) or **modelled**.

## 1. What was built

D2 as in `sip5-mac-giga.md` sections 3.5, 6.2, 7, 8.1 to 8.3, on top of Team B's SIP-5,
JSON-RPC, load generator and `scripts/pq-race.sh`, none of which were rewritten.

| Piece | Where |
| --- | --- |
| Hash chain, tag, body hash, admission tag, encodings, state rules | `crates/seth-pq/src/session.rs` |
| Decoding of the three new transaction types | `crates/seth-evm-tx/src/lib.rs` |
| Block rule: reveals, then commitments, bodies appended and executed | `crates/seth-executor/src/session.rs`, `lib.rs`, `pq.rs`; `crates/seth-giga/src/block.rs` |
| Lane marking of a commitment | `crates/seth-follow/src/main.rs` |
| Validator admission, admission tag, lane queue | `crates/seth-follow/src/admission.rs`, `crates/seth-validator/src/session.rs`, `node.rs` |
| RPC: `sei_sessionHello`, `sei_getSession`, `sei_getSessionPending` | `crates/seth-rpc/src/pq.rs` |
| Race wallet, `d2` and `d2-reanchor` variants | `crates/seth-pqrace/src/d2.rs`, `scripts/pq-race.sh` |

Flow. The wallet, bound with a SIP-5 key, sends a `PqAuthTx` to the registry whose data
is `SESSION_OPEN || k_0 || L || expiry || migration_nonce`. Each transaction is then a
commitment `sender || seq || h || Trunc128(MAC_{k_seq}(seq, h))`. Once the wallet reads
that its commitments are final and first in waiting, it sends one reveal `sender || m ||
k_m || (seq, body)*`. On an ordered reveal every node walks `k_m` back to the anchor,
derives each `k_seq`, takes for each sequence number the earliest ordered commitment
whose tag verifies, checks the body against `h`, executes the bodies in sequence order
and sets the anchor to `(m, k_m)`.

Two things differ from the wording of the task, both on purpose:

- **The commitment is 72 B after its type byte, 73 B with it**, and 89 B as submitted,
  because the 16 B admission tag rides behind it to the validator and is cut off before
  the lane. A lane block carries 73 B.
- **The types are 0x76 (commitment), 0x77 (reveal), 0x78 (revealed body, internal)**.
  0x75 is Team B's MAC bundle.

## 2. Companion-SIP rule text implemented

Written as the rules a second client would need. "MUST" rules are all implemented and
tested; the test is named after each.

**Keys.** `D = chain_id_u64 || sender_20 || sid_u32`. `k_{i-1} = H(SEI_SESS_CHAIN_V1 ||
D || i_u32 || k_i)`. `tag(seq, h) = Trunc128(H_keyed(k_seq, SEI_SESS_MAC_V1 || D ||
seq_u32 || h))`. `h = H(SEI_SESS_BODY_V1 || body)`. `H` is BLAKE3 or SHA3-256 by chain
configuration (`pq.json` `session.hash`). `sid` counts the sessions the account opened.
Vectors for both hashes: `session::tests::vectors`.

**R1 Open.** A session is opened only by a SIP-5-authorized call to the registry
`0x…5105` from the account itself. It MUST name the binding's current
`migration_nonce`, `1 <= L <= max_len`, and an `expiry` at most `max_blocks` ahead. It
adds `L * 2000` gas to the transaction's floor (this prepays the chain walk and the
set-in-waiting writes). It replaces any earlier session and increments `sid`.
(`a_session_runs_what_it_committed_once_revealed`, `a_session_ends_at_its_expiry_height`)

**R2 Commitment.** A commitment at height `b` in lane `l` is put in waiting iff the
sender has an open session that has not expired and whose `migration_nonce` is the
binding's, `index < seq <= min(L, index + W)`, `seq` is not closed, lane `l` holds no
commitment of `(sender, sid, seq)` yet, and lane `l` has fewer than `lane_budget`
commitments in waiting. Otherwise it does nothing. Its tag is NOT checked now (nobody
can: the key is secret). (`a_lane_carries_one_commitment_a_number_within_its_budget_and_window`)

**R3 Pending set in the state hash.** Commitments in waiting, their order
(height, position), the expiry queue, the closed numbers and each lane's count are
registry storage, so they are under the AppHash. (race: AppHash agreement of all nodes)

**R4 TTL and expiry close.** A commitment not revealed `ttl` blocks after it was ordered
is removed, and its `(sender, sid, seq)` is closed for good: no later commitment of that
number is accepted, and a reveal passing it runs nothing for it.
(`expiry_closes_a_sequence_number_for_good`, `a_flood_of_junk_neither_blocks_nor_outlives_its_ttl`)

**R5 Reveal.** A reveal is valid iff the session is live as in R2, `index < m <=
min(L, index + W)`, walking `k_m` back `m - index` steps gives the anchor, the block has
walked fewer than `max_steps_per_block` steps, and for every `seq` in `(index, m]` that
has a commitment whose tag verifies under `k_seq`, the reveal carries a body whose hash
is the `h` of the **earliest ordered** such commitment. An invalid reveal changes
nothing. (`a_wrong_tag_or_key_is_refused_and_changes_nothing`,
`a_reveal_without_the_committed_body_is_invalid`, `the_earliest_valid_commitment_is_taken`)

**R6 Order in a block.** All reveals of a block are applied before all its commitments.
So a reveal only ever uses commitments of earlier blocks, which were final before the
key left the wallet. (`a_commitment_forged_from_a_reveal_loses`)

**R7 Advance without apply.** A valid reveal MUST set the anchor to `(m, k_m)` and clear
`(index, m]` from waiting whatever happens to the bodies: a body that fails to decode,
names another chain, cannot pay or reverts runs as a failed transaction or not at all,
and the anchor still moves. Otherwise a disclosed key would stay usable.
(`a_valid_reveal_advances_the_anchor_whatever_its_bodies_do`)

**R8 Gaps.** A sequence number in `(index, m]` with no valid commitment is skipped and
gone. The wallet MUST NOT reveal past a number it has not seen committed and final; to
abandon a number it commits a no-op body for it. (`a_gap_is_the_thief_s_and_a_no_op_fills_it`)

**R9 Rotation and migration.** A successful `SetPQKeyTx` voids the session in the same
block. A session whose `migration_nonce` is not the binding's is dead.
(`a_rotation_voids_the_session`, `keys_do_not_cross_chains_sessions_or_rotations`)

**R10 Bounded walk.** `m - index <= W` per reveal, `max_steps_per_block` per block, and
the gas of every step was paid at open (R1).

**R11 Junk bounds.** Per lane: `lane_budget` in waiting, one per `(sender, sid, seq,
lane)`, TTL (R4), window (R2). Off chain: a validator takes a commitment only with
`Trunc128(BLAKE3_keyed(K_v,sender, SEI_SESS_ADMIT_V1 || commitment))`, where
`K_v,sender` is derived from the validator's seed and handed to the account by
`sei_sessionHello` against a SIP-5 signature over `SEI_SESS_HELLO_V1 || chain_id ||
sender || validator_key`. A validator also simulates the commitment or reveal against
its next block and refuses what would do nothing.

**R12 Execution.** A revealed body joins its block's transactions as type 0x78 from
`sender`, with the body's own nonce, fees and gas, and is ordered with them by the
SIP-6 canonical order (tip, then nonce), so a sender's bodies run in sequence order
when its nonces follow its sequence numbers. Its hash is `keccak(0x78 || sender ||
sid || seq || body)`. Commitments and reveals pay no fee; the body and the open do.

**Re-anchor (R1 again).** Opening a new session while one is live is the re-anchor:
`sid` goes up, so the old chain's keys verify nothing (the domain differs), the old
commitments in waiting stay under the old `sid` until their TTL and can never be
revealed. Because of R6 a reveal ordered in the same block as the re-anchor still
applies; one ordered after does not.
(`a_new_anchor_heals_a_leaked_seed`, `a_new_anchor_cuts_the_old_window_off`)

## 3. Values chosen

| Value | Choice | Why | Kind |
| --- | --- | --- | --- |
| Hash | BLAKE3 (SHA3-256 switchable per chain) | see 5.4 | measured |
| Tag | 128 bit | forgery needs 2^128 tries against one secret key; Grover leaves 2^64 online-only work | from the report |
| Window `W` | 256 | caps a reveal's walk at 256 hashes (0.03 ms) and what one disclosed key can cover | chosen |
| TTL | 600 blocks (about 2 min at 5 blocks/s) | long enough for a wallet to see finality and reveal through a validator outage, short enough to bound junk | chosen |
| `lane_budget` | 2^20 commitments in waiting per lane | 2^20 x about 180 B of state = 190 MB worst case per lane | modelled |
| `max_len` | 65,536 | but see attack A12: the 16,777,216 gas cap per transaction makes about 8,300 the real limit at 2,000 gas per number | modelled; 8,192 refused, measured |
| `max_blocks` | 2^22 (about 10 days) | a session should not outlive a key-rotation policy | chosen |
| `max_steps_per_block` | 2^20 | 0.12 s of BLAKE3 worst case per block on one core | modelled from measured 0.11 us/step |
| Gas per sequence number | 2,000, prepaid at open | covers one chain step, one tag check and the set-in-waiting write amortized | chosen |
| Race session length | 4,096 (`d2`) | fits the gas cap | measured |
| Re-anchor `N`, `T` | 256 transactions or 60 s | see 6 | chosen |
| Reveal flush | when `RACE_BATCH` commitments are final, or 100 ms after the first | keeps p99 flat at low rates | chosen |
| Wallet chain checkpoints | every 16th key kept | 8 hashes average to derive a key | chosen |

## 4. Race results

All **measured** on this VM unless a column says modelled. One machine, 8 cores, holds
every validator, the follower and the load generator, so the figures compare variants
with each other and say nothing absolute about a deployed network. Each run steps an
open-loop rate up by half for 20 s at a time until a step no longer keeps up, then runs
120 s at the last rate that did; "Sustained" is that 120 s run, "Peak step" the best
20 s step. Latency is from the scheduled send time of the transaction (for `d2`, of the
commitment) to its executed receipt on the follower. 2,000 accounts. "Validator cores"
is the CPU of all validators together. `classical` runs the `origin/main` binaries;
`sip5` is ML-DSA-44 `PqAuthTx`; `mac` is Team B's variant as merged at `dcc1a4a` (N=6
only); `d2` and `d2-reanchor` are this branch at `1e7121d`. The modelled verification
column is sustained tx/s times a single-core microbenchmark of the authorization check
(secp256k1 recovery 29 us, ML-DSA-44 verify, or for `d2` body hash + tag + chain step +
admission tag = 0.73 us).

**N=6, noop**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 12,807 | 12,740 | yes | 12,740 | 554 | 2,484 | 5.91 | 4.6 | 112 | 2,254 | 4.79 | 0.3990 | yes (0) | yes (7) |
| sip5 | 3,795 | 3,747 | yes | 3,747 | 980 | 2,598 | 6.63 | 17.7 | 2,493 | 34,064 | 21.27 | 0.3245 | yes (0) | yes (7) |
| mac | 12,807 | 12,771 | yes | 15,493 | 442 | 869 | 5.66 | 4.4 | 112 | 2,338 | 4.98 | 0.3738 | yes (1) | yes (7) |
| d2 | 5,692 | 3,919 | no | 5,949 | 21,192 | 46,824 | 6.24 | 15.9 | 89 | 5,492 | 3.59 | 0.0023 | yes (0) | yes (7) |
| d2-reanchor | 5,692 | 4,616 | no | 5,572 | 6,736 | 48,578 | 6.21 | 13.4 | 89 | 4,988 | 3.84 | 0.0027 | yes (0) | yes (7) |

**N=6, erc20**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 8,538 | 8,397 | yes | 11,424 | 616 | 2,068 | 5.95 | 7.1 | 181 | 3,652 | 5.11 | 0.2524 | yes (3) | yes (7) |
| sip5 | 2,530 | 2,508 | yes | 2,535 | 538 | 2,778 | 5.70 | 22.7 | 2,561 | 37,383 | 15.62 | 0.2383 | yes (0) | yes (7) |
| mac | 12,807 | 12,320 | yes | 12,320 | 1,195 | 2,343 | 6.49 | 5.3 | 181 | 3,181 | 6.53 | 0.3657 | yes (0) | yes (7) |
| d2 | 3,795 | 3,732 | yes | 4,076 | 1,810 | 4,772 | 5.99 | 16.1 | 89 | 6,220 | 3.87 | 0.0027 | yes (0) | yes (7) |
| d2-reanchor | 3,795 | 3,487 | no | 4,707 | 3,988 | 19,099 | 5.94 | 17.0 | 89 | 6,879 | 4.00 | 0.0023 | yes (4) | yes (7) |

**N=6, clob**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 8,538 | 8,441 | yes | 9,933 | 1,135 | 4,482 | 6.14 | 7.3 | 213 | 3,989 | 5.61 | 0.2663 | yes (0) | yes (7) |
| sip5 | 2,530 | 2,516 | yes | 3,173 | 802 | 2,230 | 6.04 | 24.0 | 2,593 | 37,749 | 15.83 | 0.2281 | yes (1) | yes (7) |
| mac | 8,538 | 8,499 | yes | 11,092 | 526 | 991 | 6.11 | 7.2 | 213 | 4,140 | 5.86 | 0.2497 | yes (0) | yes (7) |
| d2 | 3,795 | 3,557 | no | 4,736 | 3,028 | 9,778 | 6.18 | 17.4 | 89 | 6,961 | 4.13 | 0.0025 | yes (1) | yes (7) |
| d2-reanchor | 3,795 | 3,618 | no | 4,681 | 1,879 | 7,348 | 6.03 | 16.7 | 89 | 7,033 | 4.24 | 0.0026 | yes (2) | yes (7) |

**N=25, noop**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 98 | 98 | yes | 259 | 425 | 1,432 | 6.85 | 701.4 | 110 | 1,552,824 | 6.06 | 0.0041 | yes (1) | yes (26) |
| sip5 | 148 | 147 | yes | 190 | 1,083 | 2,174 | 6.99 | 475.5 | 2,491 | 1,064,210 | 6.26 | 0.0132 | yes (1) | yes (26) |
| d2 | 98 | 96 | yes | 139 | 2,292 | 3,712 | 6.84 | 713.6 | 89 | 1,463,449 | 5.61 | 0.0001 | yes (2) | yes (26) |
| d2-reanchor | 65 | 64 | yes | 107 | 2,202 | 4,776 | 6.91 | 1,080.1 | 89 | 2,213,726 | 5.66 | 0.0001 | yes (2) | yes (26) |

**N=25, erc20**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 148 | 147 | no | 308 | 1,192 | 5,335 | 7.03 | 478.0 | 179 | 873,997 | 5.14 | 0.0050 | yes (3) | yes (26) |
| sip5 | 148 | 146 | yes | 193 | 1,056 | 1,824 | 7.17 | 491.5 | 2,560 | 1,079,044 | 6.29 | 0.0159 | yes (3) | yes (26) |
| d2 | 65 | 64 | yes | 126 | 1,395 | 2,593 | 6.96 | 1,088.9 | 89 | 2,279,809 | 5.83 | 0.0001 | yes (3) | yes (26) |
| d2-reanchor | 65 | 64 | yes | 159 | 1,932 | 3,778 | 6.91 | 1,080.0 | 89 | 2,295,413 | 5.88 | 0.0000 | yes (2) | yes (26) |

**N=25, clob**

| Variant | Offered tx/s | Sustained tx/s | Kept up | Peak step tx/s | p50 ms | p99 ms | Validator cores (all) | Cores per 10k tx/s | Submitted B/tx | Wire B/tx | Outbound MB/s | Verify cores (modelled) | Follower kept up (lag blocks) | AppHash agrees (nodes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| classical | 148 | 147 | yes | 301 | 987 | 3,327 | 6.86 | 467.3 | 211 | 938,223 | 5.51 | 0.0049 | yes (1) | yes (26) |
| sip5 | 148 | 147 | yes | 191 | 1,006 | 1,741 | 7.20 | 490.3 | 2,592 | 1,081,243 | 6.35 | 0.0132 | yes (1) | yes (26) |
| d2 | 65 | 64 | yes | 115 | 1,519 | 2,697 | 6.85 | 1,069.5 | 89 | 2,169,459 | 5.56 | 0.0001 | yes (0) | yes (26) |
| d2-reanchor | 65 | 64 | yes | 157 | 1,912 | 3,425 | 6.97 | 1,090.7 | 89 | 2,318,303 | 5.93 | 0.0001 | yes (1) | yes (26) |

Reading it:

- **N=6.** `d2` sustains 3,560 to 3,920 tx/s against 2,510 to 3,750 for `sip5` and
  8,400 to 12,700 for `classical` and `mac`. It beats `sip5` by about 1.4x on ERC20 and
  CLOB and is level on no-op. It is 2.3x to 3.3x behind `classical`/`mac`.
- **`d2` is not limited by verification** (0.003 modelled cores). It is limited by
  doing everything twice: two submissions, two orderings and a state write and delete
  per transaction, plus, on this one machine, the wallets' finality polling (674 B and
  one storage read per commitment) served by the same validators. 16 cores per 10k tx/s
  is the measured sum.
- **Where it wins outright is bytes**: 89 B submitted and 5 to 7 kB on the wire per
  transaction across 7 nodes, against 2.5 kB and 34 to 38 kB for `sip5`; outbound
  3.6 to 4.1 MB/s against 15.6 to 21.3 MB/s.
- **The 20 s steps overstate `d2`**: no-op kept up at 5,692 tx/s for 20 s and then
  finished only 3,919 tx/s of it over 120 s (p99 47 s, nothing lost). The set in waiting
  and the wallets' backlog grow slowly at that rate. The honest sustained no-op figure
  is between 3,795 (kept up) and 3,919.
- **N=25 is machine-limited and tells nothing about the designs.** 26 nodes on 8 cores
  burn 6.8 to 7.2 cores at 65 to 150 tx/s for every variant, `classical` included
  (467 to 1,090 cores per 10k tx/s, 0.9 to 2.3 MB on the wire per transaction: that is
  idle consensus traffic divided by almost no load). The only facts to take from it:
  all 26 nodes agree on the AppHash and the follower keeps up in all twelve runs, and
  `d2`'s two-step latency stays at p99 2.6 to 3.7 s.
- AppHash agreed on every node in all 27 runs, and the follower stayed within 5 blocks.

### 4.1 Commit-final and reveal-final

Commit-final is from the commitment's scheduled send to the wallet reading it final
and first in waiting; reveal-final is from sending the reveal to the receipt. All
**measured**.

| Run | Sustained tx/s | End to end p50 / p99 ms | Commit-final p50 / p99 ms | Reveal-final p50 / p99 ms | Tx per reveal | Reveal B/tx | Reveals refused | Finality check ms per reveal | per tx | RPC B per tx |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d2 N=6 noop | 3,919 | 21,192 / 46,824 | 11,997 / 43,670 | 1,276 / 3,138 | 24.3 | 53 | 0 of 155856 | 33.36 | 1.38 | 674 |
| d2-reanchor N=6 noop | 4,616 | 6,736 / 48,578 | 4,186 / 47,933 | 825 / 2,037 | 9.2 | 57 | 33 of 189067 | 16.88 | 1.76 | 674 |
| d2 N=6 erc20 | 3,732 | 1,810 / 4,772 | 752 / 2,201 | 767 / 1,923 | 1.5 | 159 | 0 of 306232 | 9.49 | 6.35 | 674 |
| d2-reanchor N=6 erc20 | 3,487 | 3,988 / 19,099 | 1,339 / 16,390 | 1,308 / 4,411 | 2.6 | 142 | 12 of 216214 | 13.35 | 5.14 | 674 |
| d2 N=6 clob | 3,557 | 3,028 / 9,778 | 1,267 / 6,361 | 1,060 / 2,426 | 2.5 | 175 | 0 of 211239 | 12.05 | 4.78 | 674 |
| d2-reanchor N=6 clob | 3,618 | 1,879 / 7,348 | 794 / 4,460 | 830 / 2,166 | 1.6 | 188 | 3 of 287428 | 8.35 | 5.16 | 674 |
| d2 N=25 noop | 96 | 2,292 / 3,712 | 1,253 / 2,441 | 1,015 / 1,840 | 1.0 | 106 | 0 of 11769 | 1.23 | 1.23 | 674 |
| d2-reanchor N=25 noop | 64 | 2,202 / 4,776 | 1,370 / 3,822 | 792 / 1,800 | 1.0 | 106 | 2 of 7830 | 1.71 | 1.71 | 674 |
| d2 N=25 erc20 | 64 | 1,395 / 2,593 | 734 / 1,562 | 640 / 1,353 | 1.0 | 176 | 0 of 7800 | 1.12 | 1.12 | 674 |
| d2-reanchor N=25 erc20 | 64 | 1,932 / 3,778 | 1,189 / 2,864 | 711 / 1,333 | 1.0 | 176 | 0 of 7801 | 1.72 | 1.72 | 674 |
| d2 N=25 clob | 64 | 1,519 / 2,697 | 808 / 1,846 | 695 / 1,279 | 1.0 | 208 | 0 of 7800 | 1.15 | 1.15 | 674 |
| d2-reanchor N=25 clob | 64 | 1,912 / 3,425 | 1,165 / 2,632 | 711 / 1,371 | 1.0 | 208 | 0 of 7800 | 1.26 | 1.26 | 674 |

At a rate it keeps up with (ERC20, N=6), the two halves are about equal: 0.75 s to
commit-final and 0.77 s more to the receipt at p50, 1.8 s end to end against 0.54 s
for `sip5`. That 2x to 3x latency is structural: two trips through consensus.

## 5. Further measurements

All N=6, ERC20, 120 s, **measured**. The first row is the main run.

| Run | Offered tx/s | Kept up | Cores per 10k | Sustained tx/s | End to end p50 / p99 ms | Commit-final p50 / p99 ms | Reveal-final p50 / p99 ms | Tx per reveal | Reveal B/tx | Reveals refused | Finality check ms per reveal | per tx | RPC B per tx |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d2 (batch 1, 2,000 accounts, BLAKE3) | 3,795 | yes | 16.1 | 3,732 | 1,810 / 4,772 | 752 / 2,201 | 767 / 1,923 | 1.5 | 159 | 0 of 306232 | 9.49 | 6.35 | 674 |
| batch 8 | 5,692 | no | 14.6 | 4,225 | 12,205 / 34,927 | 4,965 / 28,291 | 1,307 / 2,992 | 16.3 | 124 | 0 of 153052 | 31.34 | 1.92 | 674 |
| batch 32 | 5,692 | no | 13.6 | 4,529 | 8,772 / 31,827 | 4,687 / 29,611 | 1,086 / 2,983 | 15.5 | 125 | 0 of 149506 | 30.18 | 1.94 | 674 |
| 200 accounts | 5,692 | yes | 10.7 | 5,548 | 1,444 / 4,623 | 581 / 2,418 | 633 / 1,357 | 16.3 | 124 | 0 of 41785 | 22.83 | 1.41 | 674 |
| SHA3-256 | 5,692 | no | 14.1 | 4,421 | 9,366 / 33,351 | 4,271 / 30,474 | 1,313 / 3,118 | 15.2 | 125 | 68 of 149308 | 28.64 | 1.87 | 674 |
| junk 2,000/s | 3,795 | yes | 15.9 | 3,741 | 1,241 / 2,380 | 517 / 1,113 | 560 / 1,001 | 1.2 | 168 | 0 of 375038 | 6.08 | 5.03 | 674 |

**5.1 Reveal batch size.** `RACE_BATCH` is the fewest final commitments a reveal waits
for (it flushes after 100 ms anyway). With 2,000 accounts each account sends about 2
transactions a second, so a floor of 8 or 32 never fills and the 100 ms flush decides:
both rows are the same experiment as the main row at one rate step higher, which they
then failed to hold for 120 s. Batching only shows when an account is busy: with 200
accounts (28 tx/s each) reveals carry 16 transactions, reveal bytes fall from 159 to
124 B per transaction, cores per 10k tx/s from 16.1 to 10.7, and the run sustains
5,548 tx/s at p99 4.6 s. So reveal batching is worth about 1.5x in throughput for busy
senders (market makers, the CLOB case) and nothing for one-transaction-a-second
wallets. Latency does not get worse because the wait is bounded by the flush.

**5.2 Wallet finality check.** One `sei_getSessionPending` entry per commitment: 674 B
of RPC and 1.4 to 6.4 ms of wallet wall-clock per transaction (mostly waiting on the
RPC; it falls as batches grow). This is the PoC check, which trusts the validator it
asks (attack A3). A proof-checking wallet would pay a storage proof per commitment
instead; that is not measured. Refused reveals: 0 in every `d2` run after the wallets
were made to ask the validator that owns their lane (they had asked the follower and
raced it, A11); 2 to 68 per run in `d2-reanchor` and the SHA3 run, all `Sequence`
refusals of a reveal that reached the validator on the wrong side of a block that
moved the anchor, retried.

**5.3 Junk commitments.** 2,000 junk commitments a second from accounts that hold an
admission key (the worst case R11 leaves: registered accounts committing to nothing).
242,912 were sent in the 120 s run and 7,191 admitted; over the whole run only the
first 41,423 and a few thousand later ones were admitted, because the window (256 per
account) fills and stays full until TTL. Honest load at the same rate: 3,741 tx/s,
p99 2.4 s, 15.9 cores per 10k tx/s, against 3,732, 4.8 s and 16.1 without junk. No
measurable overhead: a refused junk commitment costs one tag check and one storage
read at the RPC and never reaches a lane. What junk does cost is state: each admitted
entry is about 3 storage slots for 600 blocks.

**5.4 BLAKE3 or SHA3-256.** Single-core microbenchmark on this VM, **measured**:

| | body hash | tag | chain step | total per transaction |
| --- | --- | --- | --- | --- |
| BLAKE3 | 0.18 us | 0.20 us | 0.12 us | 0.50 us |
| SHA3-256 | 0.35 us | 0.37 us | 0.36 us | 1.07 us |

In the race the SHA3 run is within noise of the batch rows next to it (4,421 tx/s
against 4,225 and 4,529 at the same offered rate): at 1 us per transaction the hash is
0.004 cores at 4,000 tx/s either way. **Choice: BLAKE3**, because it is 2x faster, has
a native keyed mode (no prefix-MAC construction to argue about) and is already a
dependency. The case for SHA3-256 is not speed but uniformity: it is the hash family
of ML-DSA and FIPS-approved, which matters if the session MAC must sit under the same
compliance story as SIP-5. The switch is one configuration field
(`session.hash`), and both have vectors, so this stays Masih's call at no cost.

## 6. `d2-reanchor`

Same protocol, one wallet rule more: after `N = 256` transactions or `T = 60` s,
whichever first, the wallet stops committing, lets its commitments in waiting be
revealed, and opens a new session with a fresh, independent seed, signed with its
SIP-5 key (R1). `sid` goes up, so every key of the old chain verifies nothing.

Why 256 and 60 s. `N = W`: one window is what a single disclosed key can cover anyway,
so a smaller `N` buys nothing a reveal does not already bound. `T = 60 s` is under the
TTL (about 120 s) so a quiet wallet's stolen seed dies before its last commitments
would have expired, and it keeps the SIP-5 cost per account at one ML-DSA signature a
minute: at 2,548 B per open that is 42 B/s per active account, the price of 1 `sip5`
transaction a minute. A busy account (28 tx/s) re-anchors every 9 s by `N` and pays
10 B per transaction; the 89 B commitment stays the dominant cost.

What it heals and what it does not. A thief with the chain seed can spend only until
the next re-anchor (test `a_new_anchor_heals_a_leaked_seed`). A thief with the SIP-5
key is not stopped by anything here. And unlike Signal's ratchet the new seed is not
mixed with the old one: healing needs the SIP-5 key to be safer than the seed (a
hardware key signing once a minute, against a hot seed signing every transaction).
That split, not the cryptography, is the whole benefit.

In-flight race. A commitment ordered after the new session is under the old `sid` and
can never run (safe, test `a_new_anchor_cuts_the_old_window_off`); a reveal in the
same block as the open still applies (R6). The wallet therefore drains first. The race
found one real bug here (A18).

All **measured**; in brackets the plain `d2` run of the same cell.

| Run | Sessions opened | Opens per account | Bytes per open | Wallet CPU ms per open | Sustained tx/s (d2) | p99 ms (d2) |
| --- | --- | --- | --- | --- | --- | --- |
| N=6 noop | 4213 | 2.11 | 2,550 | 1.29 | 4,616 (3,919) | 48,578 (46,824) |
| N=6 erc20 | 4045 | 2.02 | 2,550 | 7.14 | 3,487 (3,732) | 19,099 (4,772) |
| N=6 clob | 4070 | 2.04 | 2,550 | 1.61 | 3,618 (3,557) | 7,348 (9,778) |
| N=25 noop | 3685 | 1.84 | 2,548 | 0.58 | 64 (96) | 4,776 (3,712) |
| N=25 erc20 | 3593 | 1.80 | 2,548 | 0.53 | 64 (64) | 3,778 (2,593) |
| N=25 clob | 3660 | 1.83 | 2,548 | 0.51 | 64 (64) | 3,425 (2,697) |

- **Bytes and CPU per account**: 2,548 B per re-anchor (one `PqAuthTx` with an
  ML-DSA-44 signature and the 56 B open) and 0.5 to 1.6 ms of wallet CPU (signing;
  the 7 ms ERC20 outlier is a saturated load generator). About 2 opens per account in
  a 120 s run plus steps, so `T` and not `N` triggered: 2,000 accounts at 3,800 tx/s
  send under 2 tx/s each.
- **Throughput**: within run-to-run spread of `d2` at N=6 (3,487 to 4,616 against
  3,557 to 3,919). At N=25 the no-op cell lost a rate step (64 against 96 tx/s) on a
  machine with no headroom.
- **p99**: worse where the run was at its limit. ERC20 N=6: 19.1 s against 4.8 s,
  and the run did not keep up; CLOB and no-op are level. At N=25: 3.4 to 4.8 s against
  2.6 to 3.7 s. The cause is the drain: an account stops committing for one
  commit-reveal round (about 1.5 s) around each re-anchor, and its transactions queue.
  A production wallet could overlap sessions instead; the rules would need a second
  live session per account, which is not built.
- `sip5`-signed setup, **measured**: binding 3,877 B per account, first open 2,548 B.

## 7. Security analysis

### 7.1 Safety argument

Claim. If (a) `H` is preimage resistant and the keyed tag is unforgeable under a secret
key, (b) the chain's ordering is final and not equivocated (fewer than f+1 of 3f+1
faulty), and (c) the wallet reveals `k_m` only after every one of its commitments for
`(index, m]` is final and is the earliest valid one of its number, then no body other
than the wallet's executes from its account through the session.

Argument. Fix a sequence number `s <= m`.

1. Before the reveal of any `k_j` with `j >= s` leaves the wallet, `k_s` is unknown to
   everyone else: the anchor and earlier reveals give only `k_i` for `i < s`, and going
   forward on the chain is a preimage. So a tag that verifies under `k_s` on any `(s,
   h')` the wallet did not commit is a forgery: probability 2^-128 per try, and tries
   are only checkable at reveal time (no offline oracle: nothing public depends on `k_s`).
2. By (c), when the key leaves the wallet, a commitment `c = (s, h, tag)` of the wallet's
   is final at some position `p` in a block before the current one.
3. After the key is out, an adversary can make valid commitments for `s`. Each is
   ordered at a position after `p`: by (b) it cannot go before a final block, and by R6
   it cannot go before the reveal's use of the set in waiting inside the reveal's block.
4. Anything in waiting for `s` ordered before `p` was made before the key was out, so by
   1 its tag does not verify (except with 2^-128), unless it is the wallet's own.
5. R5 takes the earliest valid entry: that is `c` (or an earlier commitment of the
   wallet itself). The body must hash to its `h`; second preimage on `H` otherwise.
6. R7: once the reveal is applied, `index = m`, so `k_1..k_m` verify nothing again
   (R2 and R5 require `seq > index`). R4: if the wallet never reveals, the number
   closes; a key disclosed later finds nothing in waiting it could win.
7. Replay: `D` binds chain, account and session, and R9 binds the binding, so a
   commitment or reveal means nothing anywhere else.

What the argument does **not** give, and the report's sketch glossed over:

- (c) is a wallet obligation that needs a **truthful view of finality** (A3).
- It is **not** safe against whoever holds the chain seed: unlike a SIP-5 signature
  there is no long-term secret in the loop per transaction (A9; `d2-reanchor` bounds it).
- Liveness is not covered: anyone can make the wallet's reveal invalid for a while (A2, A6).

### 7.2 Attacks tried

Immunefi: the policy is https://github.com/sei-protocol/immunefi/tree/main/program.
Two rules decide every item below, and both say **NOT WITHIN**:

- `scope-assets.md` lists only `sei-protocol/go-ethereum`, `sei-protocol/sei-chain` and
  `sei-protocol/sei-js`. `sei-protocol/seth`, and so `seth-pq`, is not a listed asset.
- `scope-impacts-body.md`, "Giga-Related Functionality": everything Giga other than the
  Giga executor and FlatKV is out of scope, Autobahn by name. D2 only exists on Autobahn lanes.

The last column also names the impact row of `scope-impacts-in-scope.md` that would
decide the item if seth-pq were listed and live, so the classification is not left implied.

| # | Attack | Result | Status | Immunefi |
| --- | --- | --- | --- | --- |
| A1 | **Front-run the reveal**: see `k_m` in the mempool or a lane, forge a commitment for the same number with another body, get it ordered first | The forged one is ordered after the wallet's final commitment and loses (R5, R6). Test `a_commitment_forged_from_a_reveal_loses` covers same block and earlier block | Fixed by design | NOT WITHIN (asset not listed; Autobahn excluded). If listed: Critical "Direct loss of funds of USD $5,000 or more", not reachable |
| A2 | **Reveal withheld by the validator** that received it: it now knows `k_m` and delays the reveal | It cannot spend (A1). It can delay until the wallet sends the reveal to another validator; TTL closes the numbers after 600 blocks if nobody orders it, and the transactions are then lost, not stolen | Open (liveness only); wallet should send reveals to 2+ validators | NOT WITHIN (asset not listed; Autobahn excluded). If listed: still not within, no impact row covers one validator delaying one account; closest is Low "include or order mempool transactions outside of protocol-defined selection and priority rules" |
| A3 | **Fake finality from a lying RPC**: the wallet's RPC says its commitment is final and first when it is not, the wallet reveals, the attacker (who controls the RPC and sees the reveal) orders its own commitment and reveal | **Works** against the PoC wallet, which trusts `sei_getSessionPending` / `eth_getStorageAt` from one follower. The thief gets exactly the numbers revealed. Fix: the wallet must check a storage proof of the set-in-waiting slot against an AppHash signed by a commit QC (pending is in the state hash precisely so this is possible), or ask f+1 validators. Not built | **Unresolved in the PoC** | NOT WITHIN as reported (asset not listed; Autobahn excluded; the path needs an RPC node run by the attacker). If listed, Critical/Medium "Direct loss of funds" would decide it, and only with a way to make an honest default-configuration node serve the false view |
| A4 | **Reorder / equivocation**: a commitment the wallet saw is reordered behind the thief's | Needs a safety break of Autobahn (f+1 faulty). D2 adds no weaker assumption than every other transaction, but adds one new consequence: a reorg after a reveal lets the thief take those numbers | By assumption | NOT WITHIN (asset not listed; Autobahn excluded). If listed: High "Unintended permanent chain split" is the row for the underlying break; D2 adds no path to it |
| A5 | **Junk-commitment flood**: fill the set in waiting with commitments nobody can check | Bounded by R11: the admission tag stops anyone without the per-account key at the RPC (before any state read); one per (sender, number, lane); window 256; lane budget 2^20; TTL. A registered account can still place 256 x N junk entries per window for free (commitments pay no fee) and renew them every TTL. Measured cost in 5.3 | Mitigated, not removed: an **Open** issue is that only the open pays, so junk is rate-limited, not priced | NOT WITHIN (asset not listed; Autobahn excluded). If listed: Medium "Block production delay exceeding 2.5 seconds" would decide it; see 5.3 for whether the measured overhead comes near |
| A6 | **Squat a victim's numbers**: a validator (which needs no admission tag for its own lane) orders junk commitments for the victim's `(sender, seq)` first | Does not block: other lanes still accept the victim's commitment (one per lane, not one per chain), and the junk fails the tag check at reveal. The wallet's finality check must compare `h`, not just presence (the PoC does). Costs the victim one extra tag check per junk entry, at most N per number | Fixed by design; test `the_earliest_valid_commitment_is_taken` | NOT WITHIN (asset not listed; Autobahn excluded) |
| A7 | **Expiry race**: let the wallet's commitment expire (TTL) just as the reveal is in flight, then commit a forgery with the disclosed key | R4 closes the number for good, so the forgery is refused and the reveal runs nothing for that number (and still advances). Test `expiry_closes_a_sequence_number_for_good` | Fixed | NOT WITHIN (asset not listed; Autobahn excluded) |
| A8 | **Cross-chain / cross-session / post-rotation replay** | The domain and R9 make them verify nothing. Test `keys_do_not_cross_chains_sessions_or_rotations` | Fixed | NOT WITHIN (asset not listed; Autobahn excluded) |
| A9 | **Stolen chain seed** (malware reads the hot seed) | The thief can spend everything up to `L` and expiry: the seed is the whole authority, and it lives in wallet memory. `d2-reanchor` cuts that to one window of 256 transactions / 60 s, after which the old seed is dead (test `a_new_anchor_heals_a_leaked_seed`), **provided the SIP-5 key itself is not stolen** | Mitigated by `d2-reanchor`; inherent to any session key | NOT WITHIN (asset not listed; Autobahn excluded). If listed: still not within, it starts from a stolen user secret and no impact row covers that |
| A10 | **Reveal without apply to burn a victim's transactions**: reveal bodies that cannot pay | Only the key holder can reveal, so this is self-harm. R7 keeps it safe. A body whose nonce is stale fails alone; the PoC wallet re-reads its nonce when it next opens a session | Fixed | NOT WITHIN (asset not listed; Autobahn excluded) |
| A11 | **Reveal sent to a validator that has not executed the commitment's block yet** | The validator refuses it (`Body(n)`), and the key is now known to that validator. Still safe (the commitment is final), the wallet retries. The first race runs had 206,068 such refusals in one run because the wallets read finality from the follower and submitted to a validator a block behind it; they now ask the validator that owns their lane, and the final runs have 0 (5.2) | Fixed in the wallet; safe either way | NOT WITHIN (asset not listed; Autobahn excluded) |
| A12 | **Parameter trap**: `max_len` 65,536 but 2,000 gas per number against the 16,777,216 per-transaction gas cap | Found in the first race run: opens of 8,192 numbers are refused by admission (16,784,000 gas, measured); the limit is about 8,300 (modelled from the gas floor). Either lower `max_len` to 8,192 minus the floor or charge per number at reveal | Open (parameter) | NOT WITHIN (not a security issue) |
| A13 | **Type collision**: 0x75 was already Team B's MAC bundle, so commitments were silently dropped by road expansion | Found in the first race run; types moved to 0x76 to 0x78 | Fixed | NOT WITHIN (not a security issue) |
| A14 | **Admission key in the clear**: `sei_sessionHello` returns the per-account admission key over the RPC transport | Anyone on path can then place that account's junk (A5 bounds apply). Production: ML-KEM encapsulate to a key in the hello, as Team B does for tag keys | **Unresolved in the PoC** | NOT WITHIN (asset not listed; Autobahn excluded). If listed: no impact row is reached, the bounds of A5 hold |
| A15 | **Same-block commitment and reveal**: wallet commits and reveals in one block to save a round | R6 makes the reveal see no commitment, so it runs nothing but still advances (R7): the wallet burns its own numbers. Wallet rule (c) forbids it | Safe by design | NOT WITHIN (asset not listed; Autobahn excluded) |
| A16 | **Griefing re-anchor race**: commitments in flight when the wallet re-anchors are stranded under the old `sid` | They can never execute (safe) and sit in waiting until TTL. The race wallet drains before re-anchoring; a wallet that does not loses those transactions. Test `a_new_anchor_cuts_the_old_window_off` | Safe; wallet rule | NOT WITHIN (asset not listed; Autobahn excluded) |
| A17 | **Quantum adversary** | Only hashes on the hot path; SIP-5 (ML-DSA-44) roots the session. Grover on the 128-bit tag needs the key, which is secret until use is over | By construction | NOT WITHIN (asset not listed; Autobahn excluded) |
| A18 | **Sequence numbers of a new session taken for the old one's**: a validator remembered the commitments it admitted by `(sender, seq)` for 64 blocks, without the session | Found in the `d2-reanchor` race: after a re-anchor the first numbers of the new session were refused as duplicates, the wallet took the refusal for "already submitted" and waited for good. No safety impact; the account was stuck until the memory aged out. The key now includes `sid` (test `takes_a_number_once_a_session`) | Fixed | NOT WITHIN (asset not listed; Autobahn excluded). If listed: still not within, self-inflicted liveness of one account |
| A19 | **Admission replays a block's expiries per submission**: checking a submitted commitment built the next block's sessions, which first expires everything `ttl` blocks old | Found in the 120 s race runs: once the chain was older than 600 blocks, every RPC submission cost as many storage reads as a whole block had commitments, admission fell behind and sustained throughput halved (3,795 offered, 1,814 finished). Anyone holding an admission key could drive it. Admission now checks against the sessions as they stand (`Block::unexpired`); consensus execution is unchanged | Fixed | NOT WITHIN (asset not listed; Autobahn excluded). If listed: Medium "Block production delay exceeding 2.5 seconds" would be the row to test it against; the measured effect was on admission, not block production |
| A20 | **Commitment accepted by a validator but never ordered** (the validator crashes or drops its queue) | The PoC wallet waits for it for good; later numbers cannot be revealed past the gap (R8). Safe. Fix: after a timeout, submit the same commitment to another validator's lane (one per lane is allowed, R2), which needs an admission key per validator | **Unresolved in the PoC** (liveness) | NOT WITHIN (asset not listed; Autobahn excluded) |

## 8. Production effort (modelled)

| Work | Estimate |
| --- | --- |
| Companion SIP text, vectors in `specs`, second-client review | 2 weeks |
| Wallet finality proof (A3): storage proof against a QC-signed AppHash, light-client code in wallets and SDKs | 4 to 6 weeks; this is the item that decides whether D2 is usable |
| ML-KEM hello and key rotation for admission tags (A14) | 1 week (Team B's code path exists) |
| Pricing junk (A5): deposit or fee on commitments, lane budget per account | 2 weeks |
| Pruning and snapshot handling of the set in waiting, state-sync tests | 2 weeks |
| Mempool: nonce-less lane queue with fair scheduling, reveals and resubmission to more than one validator (A2, A20) | 2 to 3 weeks |
| Receipts, explorers and `eth_` RPC for a two-step transaction; wallet UX for "committed" vs "executed" | 3 to 4 weeks |
| Audit of a new, stateful authorization path | 4 weeks external |
| **Total** | **about 5 months of engineer time** (21 to 24 weeks summed), on top of SIP-5 itself, which D2 needs in full. My estimate, not a quote from Teams A or B, for comparison: Team B's MAC tags add roughly 6 weeks to SIP-5 and Team A adds little beyond SIP-5 |

## 9. Recommendation

**Do not build D2 as Sei's post-quantum transaction path. Ship SIP-5 signatures (Team
A) as the authority, take Team B's MAC tags for the validator-side cost, and keep D2 as
a written-down option for one case only.**

Why, from the numbers above (I have no Team A figures on this VM; `sip5` ML-DSA-44 from
the same harness stands in for it, and `mac` is Team B's branch as merged):

| | `sip5` (A's shape) | `mac` (B) | `d2` |
| --- | --- | --- | --- |
| Sustained tx/s, N=6 (measured) | 2,510 to 3,750 | 8,500 to 12,770 | 3,560 to 3,920 |
| p50 / p99 at a rate it holds, ERC20 (measured) | 0.54 / 2.8 s | 1.2 / 2.3 s | 1.8 / 4.8 s |
| Submitted bytes per transaction (measured) | 2,491 to 2,593 | 112 to 213 | 89 + reveal 53 to 175 |
| Wire bytes per transaction, 7 nodes (measured) | 34 to 38 kB | 2.3 to 4.1 kB | 5.0 to 7.0 kB |
| Cores per 10k tx/s (measured) | 17.7 to 24.0 | 4.4 to 7.2 | 15.9 to 17.4 |
| New consensus state | none | none | set in waiting, expiry queue, closed numbers |
| Wallet must | sign | sign | hold a hot seed, prove finality, reveal, fill gaps |
| Open security items | none found here | Team B's report | A3, A14, A20 unresolved; A2, A5 open |
| Effort beyond SIP-5 (modelled) | none | about 6 weeks | about 5 months |

1. **D2 buys bytes, not throughput.** It is 28x smaller than ML-DSA-44 at submission
   and 5x to 7x lighter on the wire, and its verification is free. But on the same
   machine it sustains only 1.0x to 1.4x of `sip5` and a third of `mac`, because every
   transaction goes through consensus twice and writes and deletes consensus state.
   `mac` in this harness keeps the classical 112 B transaction, so it is not a
   like-for-like post-quantum comparison, but it shows where the ceiling is when the
   authorization is one cheap check and one trip.
2. **D2 moves the hard problem to the wallet.** Its safety rests on the wallet knowing
   its commitment is final before it reveals (7.1 c). The PoC trusts an RPC for that
   and is broken by a lying one (A3). The fix, a storage proof against a QC-signed
   AppHash checked in the wallet, is the largest item in the estimate and does not
   exist for any Sei wallet today. A signature has no such failure: it is safe however
   wrong the wallet's view of the chain is.
3. **Latency doubles by construction** (two finalities), which is the wrong direction
   for Giga.
4. **The race found five faults the unit tests had not, all in D2's new machinery**
   (A11, A12, A13, A18, A19), two of them in consensus-adjacent state handling. That is the kind of surface 5 months and an
   audit are for.

Where D2 would still be the right tool: a sender for whom bytes are the binding cost
and who can run its own follower, that is a market maker or sequencer-like service
sending tens of transactions a second. There batching works (5.1: 5,548 tx/s, 10.7
cores per 10k tx/s, 124 B per transaction with 200 busy accounts) and the finality
view is its own node, so A3 does not apply. If lane bandwidth, not CPU, turns out to
cap Giga with ML-DSA transactions, revisit D2 for that class as an opt-in on top of
SIP-5, with `d2-reanchor` on (it costs 42 B/s per account and nothing measurable in
throughput, and it is the only thing bounding a stolen seed).

Choices recorded for Masih to overrule: BLAKE3 over SHA3-256 (5.4, switchable);
`N = 256`, `T = 60 s` (6); `W = 256`, TTL 600 blocks, 2,000 gas per number (3).

To rerun: `RACE_NS="6 25" RACE_VARIANTS="classical sip5 mac d2 d2-reanchor"
scripts/pq-race.sh`; studies with `RACE_TAG`, `RACE_BATCH`, `RACE_JUNK_RATE`,
`RACE_HASH`, `RACE_ACCOUNTS`, `RACE_REANCHOR_TXS`, `RACE_REANCHOR_SECS`.
