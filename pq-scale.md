# Scaling post-quantum authorization in Seth

Branch `masih/1796462283-pq-scale`, off `masih/1796453199-pq-bytes`. Every
race below ran with the held lane block fix
`17cf65ea19b69b1bc395e9da01897dc0701fa1be` merged (`f3721ec`), without
`SETH_LOCAL_BLOCKS`. Raw results are on that branch under `pq-scale/`, each
stamped with those commits; they are not kept here.

Every number is tagged **[measured]** or **[modelled]**. Measured numbers
come from one Harbor EKS pod (96 vCPU Xeon Platinum 8488C, 185 GiB): six
validators, one follower and the load generator on the one host over
loopback, 120 s open-loop steps. A step passes when p99 time to finality is
under 2 s, at least 97% of the offered transactions are included, the RPC
refuses none, the follower's lag does not grow by more than 5 blocks over the step (it
was 0 or 1 block at both ends of every step) and all 20 sampled receipts
succeed. The knee is the highest passing step before
the first failing one.

## Summary

1. A signature costs more than its verification. Unbatched ML-DSA-44 spends
   17.4 validator cores per 10k tx/s on a no-op transfer, of which
   verification is 3.1; with one signature per 4.2 transactions it is 6.9,
   and with one per 25 it is 4.8 **[measured]**. The bytes are hashed,
   copied, stored and sent to five peers, and that is where the cores go.
2. One signature over a sender's transactions of a lane tick (`PQBatchTx`,
   built here) moves the ML-DSA-44 knee from 8k–16k to 32k–40k tx/s on the
   three workloads when 80% of the flow comes from high-rate senders, and to 96k
   tx/s on no-op transfers and 32k on the order book when 98% does
   **[measured]**. 128k failed. 100k tx/s is not shown.
3. What is left after batching is the signatures of the senders that cannot
   batch. In the 80/20 mix they are 484 of the 656 B/tx **[modelled from
   measured sizes]**. No
   ML-DSA or SLH-DSA design removes them; a smaller scheme (FN-DSA) or
   moving retail flow behind a batching relayer does.
4. Verification is already once per signature per validator
   (6.0 verifications per signature over six validators in every passing
   step **[measured]**). Swapping `fips204` for `libcrux-ml-dsa` cuts each from
   91 to 38 µs **[measured]** and is wired in.

## Ranked recommendations

| # | Change | Result | SIP-5 impact | Effort | Risk |
|---|---|---|---|---|---|
| 1 | `PQBatchTx`: one signature per sender per lane tick | Knee 2.5x–4x at 80% maker flow; 96k tx/s no-op and 32k order book at 98% **[measured]** | New transaction type and submission envelope; amendment below | 3–4 weeks to production: replacement, RPC, spec vectors, wallet support | Medium: new all-or-nothing validity rule |
| 2 | `libcrux-ml-dsa` verifier | 2.4x faster verify than `fips204`, formally verified **[measured]**; built | None | Done; review and pin | Low |
| 3 | Order-book entry point that takes many orders in one `PQAuthTx` | Same bytes as #1 for one contract **[modelled]**; no protocol change | None | Days, in the contract | Low; one hash and one receipt for all orders |
| 4 | Commit to signatures apart from transaction bodies, then serve followers and archives without them | Follower stream 2,489 → ~100 B/tx unbatched, 659 → ~86 batched **[modelled from measured streams]** | Block format change outside SIP-5; a SIP of its own | 4–6 weeks | Medium: followers trust the commit QC for authorization |
| 5 | SLH-DSA root key certifying a rotating ML-DSA hot key | No throughput change; a lattice break stops being a rebinding race **[modelled]** | Amends rotation; sketch below | 2–3 weeks | Medium: root key custody |
| 6 | SLH-DSA-SHA2-128s accounts with batching | Usable for high-rate senders only: no-op passes 16k tx/s at 80% maker flow against an unbatched knee of 4k; 151 auth B/tx at 64 per batch, 153 ms to sign a batch **[measured]** | Covered by #1 plus an allowed algorithm | With #1 | Unbatched senders pay 7.9 kB each |

Not recommended: proving finalized signatures after the fact, SLH-DSA-128f,
nonce-indexed one-time keys, an expanded-key cache and optimistic
verification. Reasons are in [Skeptic pass](#skeptic-pass).

## 1. Same-sender batching

### Design

A sender signs once per lane tick over
`(chain_id, sender, alg_id, first_nonce, count, Merkle root of the members' signing hashes)`.
Each member is an ordinary typed transaction (`0x73`) with its own hash,
receipt, gas limit and fees; only the member at `first_nonce` carries the
signature. The members travel to the node in an envelope (`0x74`) that never
enters a block.

A block authorizes a batch only when it holds every member. This costs no
Merkle paths on the wire (32·log2(count) bytes per member otherwise) and no
consensus state about half-included batches. Members need not be adjacent:
the SIP-6 canonical order interleaves senders, and the first smoke race
failed until the executor collected members across the block.

| Case | Behaviour in the build |
|---|---|
| Partial inclusion | The members present are unauthorized. The pool seals a batch into one lane block or none. |
| One member reverts or runs out of gas | Only that member fails; it still pays, like any transaction. |
| One member is malformed or was altered | The root no longer matches; the whole batch is unauthorized. Admission refuses it before it reaches a lane. |
| Nonce gap | A batch is admitted only at the sender's next pooled nonce and is never held behind a gap. |
| Replacement, cancellation | Not built. A member cannot be replaced alone because the root covers it; the amendment allows whole-batch replacement as pool policy. |
| Gas | Each member pays for its own authentication bytes, 100 gas per leaf (draft) and an equal share of one verification and one binding read. |
| `MaxPQAuthBytesPerBlock` | A batch counts as a unit and is unauthorized whole when it does not fit. |
| Pool requeue | When a block runs part of a batch's nonce range, the rest of the batch and the sender's later pooled transactions are dropped. |
| Hash and receipt | Per member, `keccak256` of its own encoding; `eth_sendRawTransaction` returns the leader's hash. |

Known gaps: whole-batch replacement, an RPC that returns every member's
hash, and spec vectors. A sender whose batch is dropped must sign again;
nothing tells it so today except the missing receipts.

### Bytes and signing cost by batch size

`seth-pqscale batch`, 68-byte calldata (an ERC-20 transfer), Harbor x86
**[measured]**. Sign and verify include building the tree; verify includes
decoding the envelope.

| Scheme | Batch | Block B/tx | Auth B/tx | Surcharge gas/tx | Sign µs/batch | Verify µs/batch |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1 | 2,561 | 2,446 | 91,236 | 234 | 39 |
| ML-DSA-44 | 4 | 748 | 634 | 23,261 | 119 | 43 |
| ML-DSA-44 | 16 | 293 | 179 | 6,227 | 249 | 58 |
| ML-DSA-44 | 64 | 180 | 66 | 1,969 | 243 | 120 |
| ML-DSA-44 | 256 | 154 | 40 | 935 | 626 | 364 |
| SLH-DSA-SHA2-128s | 1 | 7,997 | 7,882 | 1,328,212 | 153,163 | 154 |
| SLH-DSA-SHA2-128s | 4 | 2,107 | 1,993 | 332,505 | 152,965 | 161 |
| SLH-DSA-SHA2-128s | 16 | 633 | 519 | 83,538 | 152,746 | 179 |
| SLH-DSA-SHA2-128s | 64 | 265 | 151 | 21,296 | 153,000 | 236 |
| SLH-DSA-SHA2-128s | 256 | 175 | 61 | 5,767 | 153,425 | 486 |

ML-DSA signing time varies between rows because signing is rejection
sampling. A batch adds up to one tick of waiting (100 ms here) before the transaction leaves the sender; the race
latencies below include it. They do not include signing time, because the
load is signed ahead: negligible for ML-DSA, 153 ms per batch for
SLH-DSA-SHA2-128s, which a sender ticking every 100 ms needs two cores for.

### Races

Mix: 2,000 accounts; the stated share of every step comes from makers that
each send at the stated rate, batched per 100 ms tick; the rest is one
transaction at a time from the other accounts. The unbatched baseline uses
the same senders, each transaction signed alone. All **[measured]**; AppHash
agreement held in every run.

80% maker flow, 200 tx/s per maker (`race/main`, `race/knee`):

| Variant | Workload | Knee tx/s | p50 / p99 ms | B/tx | tx/sig | Validator cores | Verify cores | First failing step |
|---|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | no-op | 16,000 | 395 / 1980 | 2,492 | 1.0 | 27.8 | 4.99 | 32,000: 10,300 included, p99 14,599 ms, 2,599,870 refused |
| ML-DSA-44 | ERC-20 | 8,000 | 280 / 506 | 2,561 | 1.0 | 16.0 | 2.82 | 16,000: 15,894 included, p99 2,054 ms, 0 refused |
| ML-DSA-44 | order book | 8,000 | 290 / 532 | 2,528 | 1.0 | 21.6 | 2.48 | 16,000: 15,901 included, p99 3,386 ms, 0 refused |
| ML-DSA-44 batch | no-op | 40,000 | 390 / 669 | 656 | 4.2 | 26.9 | 2.81 | 48,000: 47,397 included, p99 2,245 ms, 0 refused |
| ML-DSA-44 batch | ERC-20 | 32,000 | 389 / 1471 | 725 | 4.2 | 29.2 | 1.77 | 64,000: 22,439 included, p99 5,365 ms, 4,984,080 refused |
| ML-DSA-44 batch | order book | 32,000 | 620 / 1522 | 692 | 4.2 | 54.1 | 1.73 | 40,000: 39,625 included, p99 2,584 ms, 0 refused |
| SLH-DSA-128s | no-op | 4,000 | 292 / 537 | 7,928 | 1.0 | 25.9 | 3.66 | 8,000: 5,065 included, p99 2,305 ms, 348,525 refused |
| SLH-DSA-128s batch | no-op | 16,000 | 376 / 677 | 1,960 | 4.2 | 28.8 | 3.49 | none; highest step tested |
| SLH-DSA-128s batch | ERC-20 | 8,000 | 296 / 482 | 2,029 | 4.2 | 16.8 | 1.78 | none; highest step tested |
| SLH-DSA-128s batch | order book | 8,000 | 322 / 553 | 1,996 | 4.2 | 22.7 | 1.75 | none; highest step tested |

The ML-DSA batch rows for no-op and the order book include the finer 40k
and 48k steps of `race/knee`, and the SLH-DSA batch no-op row the 16k step
of `race/slh16`. Unbatched ERC-20 misses 16k by 54 ms of p99. SLH-DSA
batching was not pushed to its knee: 16k no-op and 8k on the other two are
the highest steps run.

98% maker flow, ML-DSA-44 batch (`race/makers`, `race/makers500`):

| Maker rate | Workload | Knee tx/s | p50 / p99 ms | B/tx | tx/sig | Validator cores | Verify cores | First failing step |
|---|---|---:|---:|---:|---:|---:|---:|---|
| 1,000 tx/s | no-op | 64,000 | 458 / 784 | 149 | 33.5 | 34.1 | 0.56 | 96,000: 23,404 included, p99 1,160 ms, 8,710,421 refused |
| 1,000 tx/s | order book | 16,000 | 373 / 554 | 185 | 33.3 | 36.0 | 0.14 | 32,000: 1,395 included, p99 1,261 ms, 3,672,256 refused |
| 500 tx/s | no-op | 96,000 | 497 / 991 | 172 | 25.2 | 45.4 | 0.85 | 128,000: 29,933 included, p99 2,347 ms, 11,766,521 refused |
| 500 tx/s | order book | 32,000 | 405 / 696 | 208 | 25.2 | 51.6 | 0.29 | 48,000: 24,767 included, p99 2,129 ms, 2,780,806 refused |

The pool allows a sender 1,000 transactions not yet executed. A maker at
1,000 tx/s reaches that as soon as finality takes one second, and its later
batches then fail on the nonce. The 1,000 tx/s rows that fail measure that
limit, not the network; the 500 tx/s rows are the ones to read. The order
book at 48k also fails on refusals at the same limit, with 45 validator
cores busy.

At 128k tx/s the validators, follower and load generator share one 96-core
host, so that failure is not separated from the host's limit.

### What the races say

- The unbatched knee is where lane payload reaches about 40 MB/s
  (16k × 2,492 B). Batching at 80/20 moves it to 40k × 656 B = 26 MB/s, and
  at 98/2 to 96k × 172 B = 17 MB/s **[measured]**. Bytes stop being the only
  limit once signatures are a small part of them.
- Validator cores per 10k tx/s on no-op: 17.4 unbatched at 16k, 6.9 at 4.2
  tx per signature and 32k, 4.8 at 25 and 96k **[measured]**. The order book costs 17 cores per
  10k tx/s batched at 80/20 (54 cores at 32k), so on this host its knee is
  the execution of the contract.
- In the 80/20 mix, 0.24 signatures per transaction remain; 0.20 are the
  unbatched senders'. Raising the batch size past 20 changes little there.

## 2. Faster implementations

`seth-pqscale impls`, 32-byte message, Harbor x86, AVX2 and SHA-NI present
**[measured]**. Sign is the mean of serial signing; verify per second is 96
threads over the same signatures. No
arm64 machine was available: **arm64 was not run**.

| Scheme | Library | Sign µs | Verify µs | Verify/s, 96 threads |
|---|---|---:|---:|---:|
| ML-DSA-44 | fips204 (before) | 334 | 90.8 | 524,962 |
| ML-DSA-44 | fips204, key parsed once | 334 | 73.9 | 636,878 |
| ML-DSA-44 | libcrux, AVX2 (now) | 98 | 37.8 | 1,366,258 |
| ML-DSA-44 | libcrux, portable | 244 | 66.7 | 611,316 |
| ML-DSA-44 | PQClean AVX2 | 67 | 23.7 | 1,671,022 |
| ML-DSA-44 | AWS-LC | 90 | 25.8 | 1,753,674 |
| ML-DSA-44 | AWS-LC, key parsed once | 89 | 25.0 | 1,758,719 |
| SLH-DSA-SHA2-128s | RustCrypto slh-dsa 0.2.0 | 154,697 | 159.3 | 419,879 |
| SLH-DSA-SHA2-128s | fips205 | 722,813 | 701.8 | 98,985 |
| SLH-DSA-SHA2-128s | PQClean, 8-way AVX2 | 138,113 | 213.1 | 198,466 |
| SLH-DSA-SHA2-128f | RustCrypto | 7,612 | 496.5 | 136,415 |
| SLH-DSA-SHA2-128f | PQClean, 8-way AVX2 | 6,755 | 565.9 | 78,760 |

The PQClean rows were measured with `pqcrypto-mldsa` 0.1.2 and
`pqcrypto-sphincsplus` 0.7.2. Those crates are unmaintained and have open
RustSec advisories, so `seth-pqscale` no longer builds them and a rerun
gives every row but those three.

- **ML-DSA.** `libcrux-ml-dsa` is the choice: formally verified Rust, takes
  the SIP-5 context string, 2.4x faster than `fips204`. `aws-lc-rs` is 1.5x
  faster again but its API signs and verifies with an empty context only,
  which SIP-5's `PQ_TX_CONTEXT` rules out. PQClean is C without that
  assurance. Parsing the key once saves 3% with AWS-LC and 19% with
  `fips204`; an expanded-key cache is not worth its memory.
- **SLH-DSA.** On a SHA-NI machine RustCrypto already uses the hardware
  SHA-256, and the 8-way AVX2 code in PQClean signs only 11% faster and
  verifies slower. PQClean implements SPHINCS+ round 3, not FIPS 205, so it
  is a speed reference only. SHAKE variants sign 2x–5x slower than SHA2 in
  every library. There is no fast SLH-DSA-128s signer to find: 138–155 ms
  per signature is the scheme.
- **Where verification stands.** Validators' verification takes 5.0 of 27.8
  cores at the unbatched no-op knee, 2.8 of 26.9 at the 80/20 batch knee and
  0.85 of 45.4 at 96k tx/s **[measured]**. A faster verifier no longer moves
  the knee.

## 3. Verifying once

Admission and execution verify the same signature. The cache of verified
signatures was one set behind one mutex; it is now 64 shards, and its key is
the algorithm, the hash of the bound key, the signed message and the hash of
the transaction that carries the signature. A failure is never cached.
In every passing step the six validators made 5.98–6.01 verifications per
signature **[measured]**: the admitting validator verifies at admission and
hits the cache at execution, the other five verify at execution. There is
no repeat left to remove.

## 4. Follower stream without signatures (not built)

The follower's copy of the blocks (`GET_BLOCK`) is the transaction bytes:
2,489 B/tx unbatched, 659 at 80/20 batch, 172 at 98/2 batch **[measured]**.
A follower cannot drop signatures today, because the transaction hash covers
them and the block hash covers the transaction hashes.

With a block that commits to bodies and signatures apart (as SegWit does), a
follower takes each body plus a 32-byte hash per signature. **[modelled]**:
2,489 → ~100 B/tx unbatched (96% less), 659 → ~86 (87% less), 172 → ~77
at 98/2 (55% less). Batching has already taken most of what stripping would.

Trust change: today a follower rejects a block holding a forged account
signature even if a commit QC finalized it. A stripped follower executes
what the QC finalized and compares its AppHash with the AppQC, so it relies
on fewer than one third of stake being faulty for authorization, as it
already does for ordering. Spot-checking a random 1% of signatures keeps a
detection path at 1% of the bytes. A validator must never take the stripped
stream.

## 5. SLH-DSA root, ML-DSA hot key (not built)

SIP-5 rotation is authorized by the current key, so whoever forges the
ML-DSA key can also rotate the binding. A root key fixes that:

- The binding gains `root_alg_id` and `root_key_hash`, set at registration
  with proof of possession. When they are set, `SetPQKeyTx` for that address
  MUST carry a root signature over the new binding, and the current hot key
  alone cannot rotate.
- Cost **[modelled from measured sizes]**: a rotation carries the new
  ML-DSA key (1,312 B), its proof of possession (2,420 B) and the root
  signature (7,856 B), about 11.6 kB and 153 ms of signing on the cold
  device, against about 6.2 kB today with the current key's signature.
  Ordinary transactions are unchanged.
- UX: two keys to back up. The root signs only rotations, so it can stay
  offline; the 128s parameter set's limit of 2^64 signatures is no
  constraint.
- A lattice break still lets an attacker spend from any account whose
  ML-DSA key is on chain until governance deprecates ML-DSA. What changes is
  after: the attacker cannot rotate bindings, and every account with a root
  moves to a new hot algorithm under its root instead of ending in
  `ALGORITHM_DISABLED` with no recovery path.

## 6. Deferred proofs for archives (not built)

The only prover measured so far is the earlier 8.6 s for 256 hash-based
signatures (34 ms each). ML-DSA verification inside a STARK is costlier than
hashing, so at the 7.7k signatures per second of the 80/20 knee a prover
needs more than 260 cores to keep up **[modelled, lower bound]**. The cheap
alternative needs no prover: with the split commitment of section 4 an
archive drops finalized signatures and keeps their 32-byte hashes, under the
same trust as a stripped follower. Recommend that and no proof system.

## Skeptic pass

| Idea | Verdict |
|---|---|
| Many orders in one transaction (contract entry point or multicall) | Do it for the order book, alongside #1. No protocol change and no per-member envelope, but one hash, one receipt and one gas limit for all, and each contract has to add it. Not measured. |
| SLH-DSA-SHA2-128f for batching senders | 6.8 ms to sign instead of 153 **[measured]**, 17,088 B per batch: 267 auth B/tx at 64 per batch against 151 **[modelled]**. Only worth it if a maker cannot afford two signing cores. No. |
| Nonce-indexed one-time keys (WOTS under a Merkle root) | Replacing or re-signing at a nonce signs twice with a one-time key and reveals it. Wallets re-sign routinely. No. |
| FN-DSA-512 | The only candidate that shrinks the unbatched sender: 484 → ~133 signature B/tx in the 80/20 mix **[modelled]**. Not a final FIPS, floating-point signing. Measured by the other session. |
| Hash-chain sessions (a signed chain head, then a 32-byte preimage per transaction) | ~64 B/tx **[modelled]**, but a preimage seen in the pool authorizes any transaction until it is bound to one, which needs a commit-then-reveal round. Research, not a design yet. |
| Merkle paths so batches may split across blocks | Adds 32·log2(count) B per member and consensus state for open batches, to save a re-sign the pool almost never needs. No. |
| Verify after ordering, optimistically | Verification is under 20% of validator cores unbatched and under 2% batched **[measured]**. Nothing to gain. |
| Expanded-key cache | 3% with AWS-LC, not applicable to libcrux's API **[measured]**. No. |

## SIP-5 amendment draft

Text below is written to drop into SIP-5. It adds one transaction type and
one submission envelope and changes no existing rule.

> ### Constants
>
> | Name | Value |
> | --- | --- |
> | `PQ_BATCH_TX_TYPE` | `0x73` |
> | `PQ_BATCH_ENVELOPE` | `0x74` |
> | `MAX_PQ_BATCH` | 256 |
> | `G_batch_leaf` | 100 gas (draft) |
>
> ### `PQBatchTx`
>
> A `PQBatchTx` is an EIP-2718 typed transaction with the fields of
> `PQAuthTx` and two more after `alg_id`:
>
> ```text
> PQ_BATCH_TX_TYPE || rlp([
>     chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit,
>     to, value, data, access_list, authorization_list,
>     sender, alg_id,
>     batch_first_nonce, batch_count,
>     classical_signature, pq_signature
> ])
> ```
>
> A batch is the `batch_count` transactions of one `sender` with the same
> `chain_id`, `alg_id`, `batch_first_nonce` and `batch_count`, and the
> consecutive nonces `batch_first_nonce .. batch_first_nonce + batch_count - 1`.
> `batch_count` MUST be in `1..=MAX_PQ_BATCH` and `nonce` MUST be inside the
> range. The transaction whose `nonce` equals `batch_first_nonce` is the
> leader. The leader's signature fields follow the `PQAuthTx` rules. Every
> other member's `classical_signature` and `pq_signature` MUST be empty.
>
> ```text
> leaf_i        = keccak256(PQ_BATCH_TX_TYPE || rlp([fields of member i through batch_count]))
> node(l, r)    = keccak256(PQ_BATCH_ENVELOPE || l || r)
> batch_root    = binary Merkle root of leaf_0 .. leaf_{count-1} in nonce order;
>                 a node without a right sibling is promoted unchanged
> batch_message = keccak256(PQ_BATCH_ENVELOPE || rlp([
>     chain_id, sender, alg_id, batch_first_nonce, batch_count, batch_root]))
> ```
>
> The leader's signatures are over `batch_message`, with `PQ_TX_CONTEXT`.
> The signed `batch_count` fixes the shape of the tree, and the prefixes keep
> a `batch_message`, an inner node and a `tx_message` of any other type apart.
>
> **Validity.** A block authorizes a batch if and only if the block contains
> every member of the batch, and the leader's signatures verify over the
> `batch_message` recomputed from the members in the block, under
> `PQBinding[sender]` and the sender's mode at that block. Members need not
> be adjacent in the block. If any member is absent, appears twice, or the
> signatures do not verify, every member of that batch present in the block
> is unauthorized and is handled as any unauthorized transaction is.
> Authorization is decided before the first transaction of the block
> executes, as for `PQAuthTx`.
>
> **Execution.** After authorization each member is an ordinary transaction:
> it has its own transaction hash (`keccak256` of its own encoding), its own
> receipt, gas limit, fee fields and nonce check, and it succeeds or reverts
> on its own. A member that reverts or runs out of gas does not affect the
> others. A member whose nonce check fails (for example because an earlier
> member could not pay its fee) is invalid on its own, and so are the
> members after it.
>
> **Gas.** Each member pays `G_auth_byte` for its own authentication fields
> (including `batch_first_nonce` and `batch_count`), `G_batch_leaf`, and
> `ceil((G_pq_verify[alg_id] + G_binding_read) / batch_count)`. The leader
> also pays `G_additional_ecdsa` if it carries a classical signature.
> `MaxPQAuthBytesPerBlock` counts a batch's authentication bytes once, as a
> unit: a batch that does not fit whole is unauthorized whole.
>
> **Submission.** `eth_sendRawTransaction` accepts
> `PQ_BATCH_ENVELOPE || rlp([member_0, ..., member_{count-1}])`, each member
> in its block encoding, `count` in `2..=MAX_PQ_BATCH`, and returns the leader's transaction hash. The
> envelope is not a transaction and never enters a block. A node MUST admit
> or refuse the members together. A batch of one is valid in a block but a
> wallet SHOULD use `PQAuthTx` instead.
>
> **Mempool policy (non-consensus).** A batch is admitted only at the
> sender's next pooled nonce, is never held behind a gap, and is placed in
> one lane block or none. A member cannot be replaced or cancelled alone,
> because the root covers it. A node MAY replace a pooled batch whole, by a
> batch with the same `batch_first_nonce` that passes the ordinary fee bump
> rule for every member. If a block executes only part
> of a batch's nonce range, the node drops the remaining members and the
> sender's later pooled transactions, and the sender signs again from its
> new nonce.
>
> **Rationale.** The signature is the cost, not the transaction. One
> signature per sender per lane tick removes it from every transaction but
> one, and keeps the properties wallets and indexers rely on: per-transaction
> hashes, receipts, gas limits and failure. Requiring the whole batch in one
> block removes Merkle paths from the wire (32·log2(count) bytes per member)
> and any consensus state about partly-included batches.

## Security notes

- Batching adds no signature assumption: one ML-DSA or SLH-DSA signature
  over a domain-separated message. Leaves, inner nodes and the batch message
  have distinct prefixes and the signed count fixes the tree shape.
- A stripped follower stream and pruned archives weaken what a non-validator
  checks, as section 4 states.
- No issue found in this work is within the Immunefi policy. `seth` is not
  an asset in `program/scope-assets.md` (go-ethereum, sei-chain, sei-js),
  and `program/scope-impacts-body.md` excludes Giga functionality other than
  the Giga executor and FlatKV in supported environments. This branch is
  experimental code on neither.

## Limitations

- One host, loopback: no WAN latency or bandwidth limit. The other session
  owns dissemination scaling with N.
- AppHash agreement is checked once per run, after the last step, at one
  height on all seven nodes; follower lag and receipts are checked per step.
- The load is signed ahead of the run, so sender-side signing time is not in
  the latencies.
- Rates between tested steps are not known; no knee is interpolated.
- The unbatched SLH-DSA baseline ran on no-op only, at 2k, 4k and 8k:
  signing its load takes over an hour per workload, and the other session
  owns the plain reruns.
- Batch replacement is not built; arm64 was not run.
