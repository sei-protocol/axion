# Same-sender PQ batching: replacement, member hashes, production readiness

Branch `masih/1796496743-pq-batch-ready` (`masih/1796462283-pq-scale` merged
with `main`). Every number is tagged **[measured]** or **[modelled]**.
Measurements are from this branch unless a section says otherwise.

## Summary

1. **Replace/cancel.** Recommended and prototyped: a replacement starts at
   the first nonce of a queued unit, evicts the sender's whole queued tail
   from there, and every replacement transaction outbids the highest fee
   caps of everything evicted by 10% (at least 1 wei). A shorter batch, or
   one ordinary transaction, cancels or re-batches the tail. Batch
   transactions must share fee caps. Rules in "Replace and cancel".
2. **Member hashes outside validators: yes.** A transaction's hash is the
   Keccak-256 of its own encoding, which the envelope carries, so the RPC
   node names every member without the validator. Prototyped in the RPC
   crate with no validator change: `sei_sendRawTransactionBatch`,
   `sei_getBatchByHash`, pending lookups by member hash, and
   `newPendingTransactions`. Tested end to end against a stub validator that
   knows only `eth_sendRawTransaction`.
3. **AppHash disagreement: root-caused and reproduced.** The earlier
   `pq-bytes` prototype authorized members against a per-process set of
   signed roots that is wiped at 1,000,000 entries. The `pq-scale` design
   this branch builds on has no such state. Confirmed at full scale on Harbor. Section "AppHash disagreement".
4. **A consensus bug found and fixed here:** two batches of one sender with
   the same first nonce and different counts in one block were grouped as
   one and all refused. Fixed by grouping on `(sender, first_nonce, count)`.
5. **Schemes:** the account schemes are ML-DSA-87 (`alg_id` 0x04, the only
   CNSA 2.0 signature) and SLH-DSA-SHAKE-192f (0x06, the hash-based
   backup). ML-DSA-44, SLH-DSA-SHA2-128s, FN-DSA-512 and SLH-DSA-SHA2-192f
   are removed; their numbers 0x01, 0x02, 0x03 and 0x05 stay reserved. The
   AppHash runs below predate this and used ML-DSA-44.
6. **Not ready for production.** The blockers, ranked, are in "Production
   readiness". The top three: the SIP-5 text does not define the batch
   (amendment below), no wallet or SDK can produce type 0x73 batches, and a
   batch that never lands whole gives its sender no receipt.

## Commits on this branch

No PR is open.

| Commit | What |
|---|---|
| [`7baf680`](https://github.com/sei-protocol/seth/commit/7baf680dc1825378514f26f932de933f401121e4) | Pool replacement: fee bump, tail eviction, fee floor, sealed and mid-batch refusals |
| [`bf2a090`](https://github.com/sei-protocol/seth/commit/bf2a0902d7528a2eb67152b08e38bdef7e03d516) | Executor groups a sender's batches by count as well as first nonce |
| [`efd134f`](https://github.com/sei-protocol/seth/commit/efd134fc203cb053444b0903ac0b83db5b26edc0) | RPC node names and serves every transaction of a batch |
| [`9049451`](https://github.com/sei-protocol/seth/commit/9049451dddc28b3c3010b70835c3af17fff08ec9) | ML-DSA-87 and SLH-DSA-SHA2-192f account profiles; native input cap 32 KiB to 128 KiB. Superseded: the stack of pull requests 370 to 374 keeps ML-DSA-87 and SLH-DSA-SHAKE-192f only |

## Replace and cancel

### What constrains the design

- **SIP-6 picks per nonce.** Canonical ordering resolves two transactions
  of one sender at one nonce by higher effective tip, then lower hash,
  before authorization runs. Two batches that overlap are therefore mixed
  nonce by nonce unless one wins every nonce. A mixed set is incomplete for
  both, and neither is authorized. Verified by test: two equal-tip batches
  in one block both fail.
- **A part of a batch is not authorized.** Removing or replacing one member
  invalidates the signature over the rest.
- **One lane owns a sender.** Replacement happens in the pool of the
  validator that owns the sender's shard, which is the only pool holding the
  batch. No gossip-wide replacement race exists.
- **Sealed is final.** Once the first member is in a sealed lane block the
  validator has signed it, and the block cannot be changed.

### Recommended rules (R1 to R10)

- **R1 Unit.** The pool holds a sender's queue as units: a lone transaction,
  or a whole batch `(sender, first_nonce, count)`.
- **R2 Where a replacement starts.** A submission whose first nonce is
  already queued is a replacement. It must start at the first nonce of a
  queued unit. Starting inside a batch is refused (`replacement must start
  where a batch starts`).
- **R3 Sealed.** If the unit at that nonce is in a sealed lane block, the
  replacement is refused (`replacement too late: the nonce is in a lane block`).
- **R4 Tail eviction.** A replacement evicts every queued transaction of the
  sender from its first nonce on, not only the nonces it fills. The rest of a
  cut batch is unauthorized, and anything later would follow a gap.
- **R5 Fee bump.** Let `F` be the per-field maximum of `maxPriorityFeePerGas`
  and `maxFeePerGas` over everything evicted. Every transaction of the
  replacement must have both fields at least `F + max(1, ceil(F * 10 / 100))`.
  Otherwise it is refused as underpriced, with the required fees in the
  error.
- **R6 Fee floor.** Nonces the replacement leaves empty keep that bumped
  value as a floor until executed, so a cancelled tail cannot be refilled
  cheaper.
- **R7 Equal fee caps in a batch.** All members of a batch carry the same
  `maxPriorityFeePerGas` and `maxFeePerGas`. Otherwise the base fee or a
  per-nonce conflict removes one member and with it the batch.
- **R8 Cancel.** Whole-batch cancel is one ordinary transaction at
  `first_nonce` meeting R5 (a zero-value self-transfer). Partial cancel is a
  new batch over the kept prefix, also at `first_nonce`; the sender re-sends
  what it still wants after it.
- **R9 Speed-up.** The same batch re-signed with higher fee caps, meeting R5.
- **R10 Limits.** A sender keeps at most 1,000 unexecuted transactions and a
  batch at most 256. A replacement is checked against balance and pool
  capacity before anything is evicted, and pays for one signature
  verification at admission like any batch.

Single-member replacement is deliberately not offered: it cannot keep the
other members authorized. The sender replaces the batch (R9) or re-batches
(R8).

### Why this, against prior art

| System | Rule | What carries over |
|---|---|---|
| Ethereum (geth pool) | Same sender and nonce, both fee fields up 10%; blob transactions 100% | R5 uses the same 10% so wallets' speed-up logic works unchanged |
| EIP-7702 | Pools keep one pending transaction for a delegated account, since any transaction can invalidate the rest | Same reasoning as R4: evict what the replacement can invalidate |
| ERC-4337 bundlers | A UserOperation is replaced by same sender and nonce with both fee fields up 10%; one UserOp per sender per bundle unless staked | R5; R10 plays the role of the per-sender limit |
| Solana durable nonces | A signed transaction stays valid until the nonce account advances; cancel by advancing it | R8: cancel by consuming `first_nonce` |
| Intent systems (CoW, UniswapX/Permit2) | Off-chain cancel is a courtesy; binding cancel is an on-chain nonce invalidation | A pool-level cancel is best effort; only the nonce landing is binding |

Alternatives rejected:

- **Replace by `(sender, first_nonce)` with only the leader bumped.** SIP-6
  would mix the two batches at any nonce where the old member has the higher
  tip.
- **Bump over the sum of fees.** Lets one high-fee member carry low-fee ones
  that SIP-6 then drops.
- **Keep the tail after a shorter replacement.** The tail is unauthorized;
  keeping it only holds pool space.

### DoS

- Each replacement costs the sender at least 10% more per nonce, and the
  floor (R6) stops the cheap refill. Churn is bounded as in geth.
- An underpriced or mid-batch replacement is refused before signature
  verification of anything already known; a well-priced one costs one
  verification (115 µs ML-DSA-87, 3,941 µs SLH-DSA-SHAKE-192f
  **[measured]**).
- The prototype finds a sender's queued transactions by scanning the queue.
  At a 200,000-transaction pool that is linear work per replacement
  **[modelled]**; production needs a per-sender index (Seth only).

### Tests

`crates/seth-validator` pool tests cover R2 to R6 and R10. The executor test
`a_road_with_a_batch_and_its_replacement_runs_only_one_that_outbids_every_nonce` in
`crates/seth-executor/tests/sip5.rs` covers the SIP-6 interaction: equal
tips mix and fail; a full outbid wins whole; a shorter replacement runs and
the old tail is refused; one transaction cancels a batch.

## Member hashes at the RPC node

### Answer

The RPC or follower node can do all of it without validator changes. The
validator keeps answering the leader hash to `eth_sendRawTransaction`.

### What was built (`crates/seth-rpc`)

| Method | Behaviour |
|---|---|
| `eth_sendRawTransaction(envelope)` | Unchanged result: leader hash. Now also works on a forwarding follower, which used to refuse the envelope because it is not a transaction |
| `sei_sendRawTransactionBatch(envelope)` | Array of every member hash, in nonce order |
| `sei_getBatchByHash(anyMemberHash)` | `from`, `firstNonce`, `count`, `leader`, and per member `hash`, `nonce`, `status` (`pending`, `included`, `replaced`, `dropped`), `blockNumber` |
| `eth_getTransactionByHash`, `eth_getRawTransactionByHash` | Serve a pending member from the node's index, with `blockHash: null` |
| `eth_subscribe("newPendingTransactions")` | Announces every member hash, and every other transaction the node took |

How it works: the node decodes the envelope, checks it is one whole batch of
one sender, hashes each member, sends the envelope on unchanged (to the
forwarding target, to the owner of the sender's shard, or to its own pool),
and on success remembers the batch. The index holds 4,096 batches for 10
minutes, at most 512 MiB **[modelled: 4,096 x 128 KiB]**.

### Design choices

- **`eth_sendRawTransaction` stays as is.** Returning an array would break
  every client. A JSON-RPC batch of N `eth_sendRawTransaction` calls does not
  work either: members after the first carry no signature and are not valid
  alone.
- **Disagreement.** The validator answers the leader hash. If that differs
  from the hash the RPC node computed, the two decoded different batches, and
  the RPC node fails the call and remembers nothing. Tested with a validator
  that lies.
- **Status is derived, not trusted.** `included` comes from the node's own
  chain, `replaced` from the sender's executed nonce passing a member that is
  in no block, `dropped` from the 10-minute lifetime.
- **Limits.** The index is per RPC node and lost on restart. A member sent
  through another RPC node is unknown here until it is in a block. A
  production version should also answer from the validator's pool
  (`eth_getTransactionByHash` forwarded on a miss already does this for
  leaders only).

### Test

`a_follower_names_and_serves_every_transaction_of_a_batch` in
`crates/seth-node/tests/rpc.rs`: a forwarding node in front of a stub
validator; checks all hashes, the leader-hash compatibility, pending lookup
and raw lookup of every member, the subscription, batch status, the lying
validator and a malformed envelope. Passes.

## AppHash disagreement

### Root cause (verified in code)

The disagreement happened on the earlier `masih/1796453199-pq-bytes`
prototype, not on the `pq-scale` design. There, `crates/seth-sip5/src/batch.rs`
verified the leader's signature, stored `(sender, root)` in a process-wide
`HashSet`, and authorized every later member by looking the root up. The set
is cleared whole when it reaches `MAX_ROOTS = 1_000_000`. Admission adds
roots too, on the admitting validator only, so each validator reaches the
limit at a different moment. A member executed after one validator's clear
and before another's is authorized on one and refused on the other. State
diverges from that block on.

The "bad nonce: got 625, want 601" lines are the effect: after a refused
member, that sender's later nonces fail on the validators that refused it.
The full lane mempool is not a cause; it coincided with the high rate that
got the run past one million batches.

### Local reproduction with logs kept **[measured]**

Six validators and a follower on one 8-vCPU VM, ML-DSA-44, batch 16, no-op,
2,000 then 3,000 tx/s for 30 s each, 500 accounts, built from `pq-bytes` with
one test knob added (`SETH_MAX_ROOTS`) and a log line at each clear.

| Run | Root limit | AppHash agreement | Detail |
|---|---|---|---|
| Lowered limit | 2,000 | **false**, checked at road 125 | Every node logged one clear. At road 124 two nodes rejected 8,576 transactions and five rejected 8,577; the chain stalled in the next step |
| Control | 1,000,000 | true, checked at road 352 | 90,000 of 90,000 included, no refusals |

Why the original repeat agreed **[modelled]**: the flagged run (24,000 to
40,000 tx/s, five 120 s steps, batch 16) offered about 1.2 million batches in
one process lifetime, above the limit. The repeat (32,000 to 40,000, three
steps) offered about 0.81 million, below it.

### Status on this branch

`pq-scale` and this branch authorize a batch from the block alone: the
executor collects each `(sender, first_nonce, count)` group in the block,
requires it complete, and verifies its one signature. No process-local state
takes part, so the same failure cannot occur.

### Harbor confirmation

Both designs ran on one 96-vCPU Harbor pod (`devin-pq-batch-a`, `eng-masih`,
185 GiB), one after the other: 6 validators and a follower, no-op, ML-DSA-44,
16 transactions per batch, five 120 s steps at 24,000 to 40,000 tx/s. All
numbers below are **[measured]**.

| Step, tx/s | Old design (`pq-bytes`): included of sent | New design (this branch): included of sent |
|---:|---:|---:|
| 24,000 | 2,880,000 of 2,880,000 | 2,880,000 of 2,880,000 |
| 28,000 | 3,360,000 of 3,360,000 | 3,360,000 of 3,360,000 |
| 32,000 | 3,840,000 of 3,840,000 | 3,840,000 of 3,840,000 |
| 36,000 | 4,320,000 of 4,320,000 | 4,320,000 of 4,320,000 |
| 40,000 | 1,786,418 of 4,800,000 | 4,800,000 of 4,800,000 |
| AppHash agreement | **false**, checked at road 2943 | **true**, checked at road 3637 |

Old design. Every node's AppHash matched the committee at every check up to
road 2900, through the first four steps. In the 40,000 step each of the
seven nodes logged `batch roots cleared at 1000000 roots` once, within 1.4 s
of one another and at different roads (2883 to 2890). The first road with
any rejected transaction is 2901, with 8,572 transactions: the seven nodes
rejected seven different counts, from 2,088 to 2,301. Of the 33 roads with
rejections (2901 to 2941), 27 have counts that differ between nodes. No node
logged an AppHash match after road 2900. The load generator saw
`the lane's mempool cannot take it` and `bad nonce: got 615, want 591`, the
refusals of the original incident, and 1,672,859 transactions were refused
at the RPC. So the incident is the root set being cleared, at the limit it
ships with, and the full mempool and the nonce errors follow from it.

New design. No transaction was rejected on any road, the RPC refused none,
and every node logged an AppHash match at each of its 71 checks. Median
finality was 299 to 389 ms. Limit of this run: the new design did not
saturate at 40,000 tx/s, so its behaviour with a full lane mempool was not
exercised here.

Logs of every node for both runs are kept. The pod and its PVC are deleted;
no other resource in the namespace was touched.

## Cryptography and CNSA 2.0

The batch signs `alg_id`, and verification, lengths and gas all dispatch on
it through one scheme registry, so a scheme is one table row.

| `alg_id` | Scheme | NIST category | CNSA 2.0 | Public key / signature (bytes) | Verify µs **[measured]** | Sign µs **[measured]** | `G_pq_verify` |
|---|---|---|---|---|---|---|---|
| 0x04 | ML-DSA-87 | 5 | **Yes** | 2,592 / 4,627 | 115 | 250 to 750 | 130,000 |
| 0x06 | SLH-DSA-SHAKE-192f | 3 | No (accepted as backup) | 48 / 35,664 | 3,941 | 74,730 | 4,700,000 |
| 0x07 | ML-DSA-65, only in a build with the `ml-dsa-65` feature | 3 | No | 1,952 / 3,309 | 72 | not kept | 80,000 |

Retired and never reused: 0x01 (ML-DSA-44), 0x02 (SLH-DSA-SHA2-128s), 0x03
(FN-DSA-512) and 0x05 (SLH-DSA-SHA2-192f). The `fn-dsa` dependency is gone.

Measured with `seth-pqscale batch` on the 8-vCPU session VM, median, one
core. CNSA 2.0 names ML-DSA-87 as its only general-purpose signature
(LMS and XMSS are for firmware). SLH-DSA is not in CNSA 2.0 at any parameter
set; it stays as the hash-based backup by decision, with the standard
FIPS 205 SHAKE parameters. SLH-DSA-SHAKE-192f is category 3; a category 5
backup would be SLH-DSA-SHAKE-256s (29,792-byte signature, slower signing)
or 256f (49,856 bytes), neither built here.

Batching **[measured]**:

| Scheme | Auth bytes per tx at batch 1 / 16 / 256 | Verify µs per tx at batch 1 / 16 / 256 |
|---|---|---|
| ML-DSA-87 | 4,653 / 317 / 48 | 115 / 8.8 / 2.1 |
| SLH-DSA-SHAKE-192f | 35,690 / 2,257 / 169 | 3,941 / 251 / 18 |

Local races, six validators, a follower and the signer on the 8-vCPU VM,
no-op, 20 s steps, application hash agreed in each **[measured]**:

| Scheme | Mode | Transaction bytes | Highest rate included in full |
|---|---|---|---|
| ML-DSA-87 | lone | 4,698 | 989 tx/s of 1,000 offered |
| ML-DSA-87 | 16 per signature | 365 | 15,653 tx/s of 16,000 offered |
| SLH-DSA-SHAKE-192f | lone | 35,735 | 96 tx/s of 100 offered |
| SLH-DSA-SHAKE-192f | 16 per signature | 2,305 | 783 tx/s of 800 offered |

Costs of the large schemes:

- ML-DSA-87 binding costs 6,451,261 gas **[measured, executor test]**,
  mostly the 81 storage words of the key. Storing the key hash and carrying
  the key in calldata or a blob-like side store would cut it; that is a
  SIP-5 change.
- One unbatched SLH-DSA-SHAKE-192f transaction pays 5,273,140 gas of
  authorization surcharge **[measured]**, and a binding signed by three such
  keys about 15.8M, close under the 2^24 transaction gas cap **[modelled
  from the gas schedule]**.
- Lone SLH-DSA-SHAKE-192f collapses under overload: at 200 tx/s offered the
  network included 36 tx/s **[measured]**. It is a backup key, not a
  scheme for flow.
- The registry native contract takes 128 KiB of input, three signatures of
  the longest scheme; other native contracts keep 32 KiB.

Recommendation: ML-DSA-87 as the default account scheme and
SLH-DSA-SHAKE-192f (or 256s if category 5 is required of the backup too) as
the root or backup key.

## Against the no-protocol-change alternative

A multi-order entry point (multicall in calldata, or a CLOB `placeOrders`)
needs no SIP-5 change: one ordinary PQ transaction, one signature, N
actions.

| | `PQBatchTx` | Multicall / multi-order entry point |
|---|---|---|
| Protocol change | New batch domain, all-or-nothing rule, envelope | None |
| Signature cost per action | Same: one signature over N | Same |
| Hash, receipt, nonce per action | Yes | No: one hash, one receipt, logs distinguish actions |
| Failure isolation | Each member succeeds or reverts alone | Contract decides; default is all revert |
| Replace/cancel | Rules R1 to R10, new pool code | Ordinary single-transaction replacement |
| Gas limit | Per member (16.7M each) | One transaction cap (16.7M) for all actions |
| Wallet/SDK | Needs new type and envelope support | Works today with any SIP-5 signer |
| Works for arbitrary targets | Yes | Only through a generic multicall, where `msg.sender` becomes the multicall contract unless the account is the caller (EIP-7702-style delegation) |
| Indexers, explorers | Unchanged per transaction | Must decode inner calls |
| Parallel execution | Members are separate transactions | One transaction, serial inside |

Recommendation: ship the CLOB multi-order entry point first for market
makers, since it captures the same signature saving with no consensus risk.
Keep `PQBatchTx` for flows that need per-action hashes and receipts or
independent failure, and land it only with the amendment and the blockers
below closed.

## Production readiness

Immunefi: every row is **NOT WITHIN** the policy as it stands. Deciding
facts: `sei-protocol/seth` is not in `scope-assets.md` (only `go-ethereum`,
`sei-chain`, `sei-js`), and the "Giga-Related Functionality" exclusion puts
Autobahn out of scope. The last column names the impact row that would
apply if the same behaviour shipped in an in-scope asset.

Severity is for a production launch of batching. "Where" is one of SIP-5
amendment, specs, sei-chain, Seth.

| # | Issue | Severity | State on this branch | Fix | Where | Immunefi if it were in scope |
|---|---|---|---|---|---|---|
| 1 | Batch is not in SIP-5: domain `0x74`, envelope, all-in-one-block rule, gas | Blocker | Prototype only | Amendment below, then spec vectors | SIP-5 amendment, specs | n/a (not a vulnerability) |
| 2 | Process-local authorization state split the chain (`pq-bytes`) | Critical, fixed by design | Absent here; reproduced on `pq-bytes` | Rule: authorization reads only the block and pre-block state; conformance vector with a member whose leader is in an earlier block | specs, Seth | High: unintended permanent chain split requiring hard fork |
| 3 | Same first nonce, different count, grouped as one batch | High, fixed | Fixed in [`bf2a090`](https://github.com/sei-protocol/seth/commit/bf2a0902d7528a2eb67152b08e38bdef7e03d516) | Group by `(sender, first_nonce, count)`; state it in the amendment | SIP-5 amendment, Seth | Low: transactions included or ordered outside protocol rules (no split: every validator refused alike) |
| 4 | No receipt for a batch that never lands whole | High | Open | Members refused as unauthorized leave no receipt and no nonce change. Senders learn only by timeout. Serve refusals by hash (`sei_getBatchByHash` status from the validator's refusal list) | Seth | n/a |
| 5 | Wallets and SDKs cannot build type `0x73` batches or the `0x74` envelope | High | Only `seth-pqload` signs them | Publish the encoding and vectors; ship a viem/ethers signer and serializer; without it use the multi-order entry point | SIP-5 amendment, sei-js | n/a |
| 6 | Replacement of overlapping batches mixes under SIP-6 | High, mitigated | R5 and R7 in the pool; executor refuses mixed sets | Make R7 (equal fee caps) a validity rule, not only pool policy, so a block cannot carry a batch SIP-6 will cut | SIP-5 amendment | Low: ordering outside protocol rules |
| 7 | Partial inclusion across lane blocks or roads | High, handled | Pool seals a batch whole or defers it; refuses one no lane block can hold (2,000 transactions, 2,048,000 bytes); executor refuses a partial batch | Keep; add a vector for a batch split across two roads; cap batch bytes in the amendment | SIP-5 amendment, Seth | n/a |
| 8 | Pool requeue drops the rest of a batch after a road restart | Medium | As designed: the remainder is dropped, the sender is not told | Tell the sender (issue 4); count drops in a metric | Seth | n/a |
| 9 | Replacement lookup scans the whole queue | Medium | Linear scan | Per-sender index before production | Seth | Medium if exploitable: block production delay over 2.5 s by crafted transactions; not shown |
| 10 | Gas fairness inside a batch | Medium | Verification gas is split across members; each pays 100 per leaf and 16 per auth byte | Decide who pays when a member reverts (today each pays its share regardless). State the split and rounding in the amendment | SIP-5 amendment | Low: fee calculation outside protocol bounds, if the split were ambiguous |
| 11 | `MaxPQAuthBytesPerBlock` counts a batch once | Medium | Implemented | State it; without it large-signature batches crowd the budget (one SLH-DSA-SHAKE-192f signature is 35,664 bytes against a 64 MiB default) | SIP-5 amendment | n/a |
| 12 | Maximum batch size 256 | Medium | `MAX_BATCH = 256` | Keep 256 or lower to 64: at 256 the saving over 64 is 52 bytes per transaction for ML-DSA-87 **[measured: 100 to 48 bytes of authorization]** while the all-or-nothing blast radius quadruples | SIP-5 amendment | n/a |
| 13 | Admission DoS: an invalid batch costs one verification plus N hashes | Medium | Underpriced and malformed batches are refused before verification | Rate-limit batch envelopes per connection; verify only after cheap checks (already so) | Seth | Medium if it crashed RPC nodes via EVM JSON-RPC; not shown |
| 14 | RPC member index is per node, in memory, 10 minutes | Medium | Prototype | Answer misses from the owner validator's pool; persist nothing | Seth | Medium if unbounded; bounded here at 4,096 batches |
| 15 | Forwarding follower refused batch envelopes; envelope skipped shard-owner routing | Medium, fixed | Fixed in [`efd134f`](https://github.com/sei-protocol/seth/commit/efd134fc203cb053444b0903ac0b83db5b26edc0) | Done | Seth | n/a |
| 16 | Key rotation mid-batch | Low | A batch is authorized against the binding as of the start of its block, and a rotation takes effect at `activate_height`, so a batch is under one key | State it: the binding read is pre-block state at the block's height | SIP-5 amendment | n/a |
| 17 | Classical cutoff and DUAL mode | Medium | `sign_batch` clears the classical signature, so an account that must dual-sign cannot batch **[inferred from code, not tested]** | Either define the classical signature over the batch message or state that batches need a PQ-only mode | SIP-5 amendment | n/a |
| 18 | Followers and archives re-verifying | Low | Followers run the same executor and verify one signature per batch; history replays without extra state | Keep. If signatures are ever pruned from archives, a batch needs its leader's signature and all leaves to re-verify | specs | n/a |
| 19 | State sync | Low | No batch state exists outside blocks, so a snapshot needs nothing extra | Keep it that way (see issue 2) | specs | NOT WITHIN in any case: StateSync Peer exclusion |
| 20 | Reorg and epoch boundaries | Low | Roads are final; a lane that will not finalise its blocks unseals them back to the queue whole. A batch signed for one epoch's committee is unaffected: the signature does not cover the committee | Vector: batch sealed at an epoch change | Seth | n/a |
| 21 | Receipts and logs | Low | Each member has its own receipt, gas and log index; nothing links a member to its batch | Add `batch: {firstNonce, count}` to the transaction object for type `0x73` | Seth, sei-js | n/a |
| 22 | `debug_trace*` | Low | Seth serves no `debug_trace*` method at all. Members are ordinary transactions, so tracing needs nothing batch-specific once it exists | Trace a member alone with the batch pre-authorized | Seth, sei-chain | n/a |
| 23 | Fee market | Low | Members pay base fee and tip each; a batch gets no discount beyond shared verification gas | Keep. R7 keeps a base-fee rise from cutting a batch | SIP-5 amendment | n/a |
| 24 | MEV and front-running | Low | Members are visible together to the lane owner, who can order others around them but cannot drop one without dropping all. All-or-nothing gives a censoring proposer a cheaper lever: withholding one member withholds the batch | Accept; document. Lane ownership already makes one validator the sender's sequencer | SIP-5 amendment (note) | Low: ordering outside protocol rules, only if a non-proposer could cause it; not shown |
| 25 | Metrics | Low | Only `seth_follow_pq_verifies_total` and `seth_follow_pq_verify_seconds_total`; the pool counts replacements internally | Add batches admitted, replaced, refused by reason, dropped on requeue, members per batch, index size | Seth | n/a |
| 26 | Native contract input cap below one SLH-DSA-SHAKE-192f signature | Medium, fixed | Raised to 128 KiB for the registry only | Done; state the cap in specs | specs, Seth | n/a |

sei-chain needs no change for any row unless batching is also wanted in the
Go node, in which case rows 1 to 3, 6, 7, 10 and 11 apply there as consensus
code and would then be Immunefi-relevant.

## Draft SIP-5 amendment

> ### Batched authorization
>
> **Constants.** `PQ_BATCH_TYPE = 0x74`. `MAX_BATCH = 256`. `G_batch_leaf = 100`.
>
> **Batch fields.** A `PQAuthTx` (type `0x73`) MAY carry `batch = (first_nonce: uint64, count: uint16)`. `count` MUST be between 1 and `MAX_BATCH` (the prototype accepts 1; 2 is the sensible minimum). A transaction with `batch` set is a *member*. The member whose nonce equals `first_nonce` is the *leader*. Members other than the leader MUST have empty `pq_signature`. Every member MUST have empty `classical_signature`.
>
> **Batch message.** Let `leaf_i` be the SIP-5 signing hash of member `i` (which covers its `batch` field), for nonces `first_nonce … first_nonce + count − 1`. Let `root` be the root of the binary Merkle tree over the leaves in nonce order, where an inner node is `keccak256(PQ_BATCH_TYPE ‖ left ‖ right)`, a leaf is used as it is, and a node without a sibling rises unchanged. The leader's `pq_signature` MUST be a valid signature, under `alg_id` and context `SEI_SIP_5_V1`, over
> `keccak256(PQ_BATCH_TYPE ‖ rlp([chain_id, sender, alg_id, first_nonce, count, root]))`.
>
> **Equal terms.** All members MUST have the same `chain_id`, `sender`, `alg_id`, `max_priority_fee_per_gas` and `max_fee_per_gas`.
>
> **Validity in a block.** After SIP-6 canonical ordering and before execution, group the block's members by `(sender, first_nonce, count)`. A group is *complete* if it holds exactly `count` members with consecutive nonces from `first_nonce`. Members of a complete group are authorized if and only if the batch message verifies against the sender's binding in the state before the block, at the block's height, and the sender's mode permits a PQ-only signature. Members of a group that is not complete, or whose signature fails, are refused as unauthorized: they produce no receipt, pay no fee and do not advance the nonce. Authorization MUST depend only on the block's contents and the pre-block state.
>
> **Gas.** Each member's intrinsic gas adds `G_batch_leaf`, `G_auth_byte` per byte of its own authorization data, and `ceil((G_pq_verify(alg_id) + G_binding_read) / count)`.
>
> **Authentication bytes.** A complete group counts once against `MaxPQAuthBytesPerBlock`, by the sum of its members' authorization bytes.
>
> **Submission.** A batch is submitted as `PQ_BATCH_TYPE ‖ rlp([member_0, …, member_{count−1}])`, each `member_i` the member's typed encoding. `eth_sendRawTransaction` returns the leader's hash. Each member's transaction hash is the Keccak-256 of its typed encoding.
>
> **Pool policy (non-normative).** A node SHOULD admit a batch only whole, SHOULD place all members in one lane block, and SHOULD apply replacement rules R1 to R10 of the batching report: a replacement starts at a unit's first nonce, evicts the sender's queued tail, and raises both fee fields of every transaction by at least 10% over the highest evicted.
>
> **Algorithms.** `alg_id 0x04` is ML-DSA-87 (FIPS 204; public key 2,592 bytes, signature 4,627 bytes; `G_pq_verify = 130,000`). `alg_id 0x06` is SLH-DSA-SHAKE-192f (FIPS 205; 48 and 35,664 bytes; `G_pq_verify = 4,700,000`). Both use the pure variant under context `SEI_SIP_5_V1`. `alg_id` 0x01, 0x02, 0x03 and 0x05 are retired and MUST NOT be assigned again.

Open points the amendment must settle before it is final: the minimum
`count`, whether DUAL
accounts may batch (row 17), and `MAX_BATCH` (row 12).

## What is worth landing alone

1. The executor grouping fix [`bf2a090`](https://github.com/sei-protocol/seth/commit/bf2a0902d7528a2eb67152b08e38bdef7e03d516), if `pq-scale` lands at all.
2. The RPC change [`efd134f`](https://github.com/sei-protocol/seth/commit/efd134fc203cb053444b0903ac0b83db5b26edc0): it also fixes forwarding followers refusing
   batches.
3. The ML-DSA-87 and SLH-DSA-SHAKE-192f scheme registry, independent of
   batching.

## How to reproduce

```
cargo test -p seth-validator mempool
cargo test --release -p seth-executor --test sip5
cargo test -p seth-node --test rpc a_follower_names
cargo run --release -p seth-pqscale -- batch
```

AppHash disagreement on `masih/1796453199-pq-bytes` (with the
`SETH_MAX_ROOTS` knob; omit it for the control):

```
SETH_MAX_ROOTS=2000 SIZES=6 WORKLOADS=noop VARIANTS=sip5-b16 \
  RATES="2000 3000" STEP_SECS=30 ACCOUNTS=500 PQ_CONSENSUS=classical \
  scripts/pq-race.sh
```
