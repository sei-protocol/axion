# Cutting post-quantum authorization bytes

Measurements of every credible way to shrink ML-DSA-44 and SLH-DSA-SHA2-128s
authorization bytes on the wire and on disk under SIP-5, on top of the
`seth-pq` race. Each figure is tagged **[measured]** (run here),
**[modelled]** (arithmetic on measured or published sizes), **[inferred]**
(read from code or a specification, not run) or **[blocked]** (could not be
run, with the reason).

The SIP-5 properties held fixed are: only the bound PQ key authorizes, and
anyone, followers and archives included, can verify the authorization later.
A technique that needs SIP-5 changed says which change.

Two rounds of measurement are reported. The first ran on one 8-vCPU machine
and is kept as "Earlier run: 8 vCPU". The second ran on Harbor (96 vCPU per
network) with the held-block fix from sei-protocol/seth#368 built into every
cell, and adds SLH-DSA, same-sender batching in the race and committee
sizes up to 50. Where the two differ, Harbor is the one to use: the 8-vCPU
machine was CPU-bound for ML-DSA.

**Flagged.** One Harbor network ended with validators disagreeing on the
AppHash: ML-DSA-44 batch 16, no-op, N=6, the 24,000 to 40,000 tx/s run, at
height 3,538. It is the measurement-only batching prototype under overload,
not the held-block fix, and a repeat at 32,000 to 40,000 tx/s agreed.
Details are under "Flagged cells". No N=12, 25 or 50 network disagreed.

## Recommendation

1. **Validators execute the lane blocks they hold.** Done: merged as
   sei-protocol/seth#368. On Harbor it cuts ML-DSA-44 from 34.1 kB to
   18.4 kB on the wire per transaction at 6,000 tx/s **[measured]**. With
   it and enough cores ML-DSA-44 passes 16,000 tx/s of no-ops at N=6. No
   SIP-5 change.
2. **Specify same-sender Merkle batching as a SIP-5 amendment.** It is the
   largest cut that keeps ML-DSA and SLH-DSA: 5.3 kB/tx on the wire for
   ML-DSA at batch 16, 7.4 kB for SLH-DSA at batch 16 and 5.7 kB at batch
   64, against 18.4 kB and 52 kB unbatched, and it divides signing CPU by
   the batch size, which is what makes SLH-DSA usable at all above a few
   hundred transactions a second **[measured, raced]**. The prototype
   raced here is not a design: it produced the flagged AppHash
   disagreement. Batch 16 is enough for ML-DSA; SLH-DSA wants 64.
3. **Cut the per-tick committee traffic before growing the committee.**
   Lane votes are N²(N−1) messages a tick and each 224 B vote is padded to
   a 1,044 B frame. At N=25 this, not transactions, is most of the wire for
   classical and PQ alike **[measured]**. One vote a tick covering all
   lanes and coalescing small messages into a frame are the two changes.
4. **FN-DSA-512 remains the smallest single-signature option** (737 B
   transaction, 7.6 kB/tx on the wire at 6,000 tx/s, 40,000 tx/s passed)
   but needs a new algorithm id, FIPS 206 to be final and an audited
   signer. Batching gets ML-DSA below it on the wire without any of that.
5. Do not pursue generic compression of signatures, entropy coding of
   ML-DSA, erasure-coded or direct-to-owner lane dissemination, LMS/XMSS
   for accounts, or proof aggregation inside the lane tick. The
   measurements below rule each out.

## Ranked table

Raced rows are Harbor, no-op at 6,000 tx/s offered, N=6 and a follower, all
with the held-block fix except the baseline; wire bytes are sealed frames
from all six validators divided by included transactions. Rows marked "not
raced" are bench or model figures. Stored bytes are per transaction in a
lane block; nodes store lane blocks whole **[inferred from the code]**.

| # | Technique | Tx bytes (stored) | Wire B/tx | CPU | SIP-5 change | Risk | Status |
|---:|---|---:|---:|---|---|---|---|
| – | ML-DSA-44, validators re-fetching (baseline) | 2,491 | 34,106 | sign 485 µs, verify 100 µs | – | `fips204` 0.4.6 unaudited | measured, raced |
| 1 | Validators execute the lane blocks they hold | 2,491 | 18,406 (−46%) | none | none | low; block still checked against its header hash | measured, raced, merged |
| 2 | 1 + same-sender Merkle batch of 16 (64), ML-DSA-44 | 350 (307) | 5,260 (5,008), −85% | sign 72–97 (42–66) core-µs/tx | new transaction form | medium as a design; the prototype here is unsafe | measured, raced |
| 3 | 1 + FN-DSA-512 | 737 | 7,612 (−78%) | sign 279 µs, verify 18 µs | new algorithm id | high: draft standard, floating-point signer, unaudited crate | measured, raced |
| 4 | 1 + SLH-DSA-SHA2-128s batch of 16 (64) | 690 (420) | 7,357 (5,698) | sign 14,000 (3,500–4,700) core-µs/tx | new transaction form | as 2; signing still 20 to 60 times ML-DSA | measured, raced |
| 5 | 1 + SLH-DSA-SHA2-128s unbatched | 7,927 | 52,356 at 5,000 tx/s | sign 220,000 core-µs/tx | none | signer cost: 1,100 cores per 5,000 tx/s | measured, raced |
| 6 | One lane vote a tick, small messages coalesced per frame | – | removes up to 80% of classical wire bytes at N ≥ 12 | less sealing | none | low | measured as cost, not built |
| 7 | Signature segregation (prune after finality) | 71 on pruned nodes, 2,491 on archives | follower stream 2,502 → ~71; validator streams unchanged | none | witness commitment in the block; availability rule | medium: later verification depends on archives | modelled |
| 8 | SLH-DSA-SHA2-128-24 (SP 800-230 draft) | 3,927 vs 7,927 | not raced | signing slower than 128s per the draft | new algorithm id and a hard 2^24 signature cap per key | high: forgery risk past the cap, draft | modelled |
| 9 | LMS (H10/W8) | 1,523 | not raced | sign 1.25 ms, verify 1.30 ms | new algorithm id, stateful keys | very high: one reused state index forges | measured in bench |
| 10 | zstd on whole lane blocks | 2,491 → ~2,440 (−2.0% noop, −4.6% ERC-20) | same ratio | 86–209 MB/s per core | none (transport only) | low | measured |
| 11 | ML-DSA hint coding | 2,452 (−1.6%) | same ratio | encode 19 µs, decode 22 µs | none if decoded before hashing | low, not worth it | measured |
| 12 | STARK aggregation of signatures | ~0 per tx at large N | not raced | 8.6 s to prove 256 Lamport signatures | signatures replaced by a proof | very high | measured proxy |
| 13 | Erasure-coded or direct-to-owner proposals | 2,491 | no reduction: copies are at N−1 for N = 6, 12, 25 | – | none | – | measured as cost, not built |
| 14 | Generic compression of single signatures or transactions | 2,491 | 0% to −1.4%, −3.3% with a dictionary | – | none | – | measured |
| 15 | Public keys out of transactions | already done | – | – | none | – | confirmed |

## Harbor rerun: N=6 and a follower on 96 vCPU **[measured]**

Rerun of the race where ML-DSA is not CPU-bound, with SLH-DSA-SHA2-128s and
same-sender Merkle batching added.

- **Where.** EKS cluster `harbor`, eu-central-1, namespace `eng-masih`, two
  pods labelled `devin-pq-bytes`, each alone on a `c7i.24xlarge` (96 vCPU,
  192 GiB) with a 600 GiB gp3 volume. Every network (validators, follower
  and load generator) runs inside one pod over loopback, as on the 8-vCPU
  machine, so the numbers have no real network latency or bandwidth limit.
- **Which code.** Every cell in this section and the next is built from this
  branch with the held-block fix merged in at commit
  `17cf65ea19b69b1bc395e9da01897dc0701fa1be` (the first commit of
  sei-protocol/seth#368; merge `d462481` here). The rows named "re-fetching
  (baseline)" run the same binary with `SETH_FETCH_HELD_BLOCKS=1`, a test
  pin that restores the old behaviour; they are the only cells without the
  fix in effect. The review follow-up `b4679e0f81d5ccbf03b077ad13e9513d163f4c27`
  (ask a peer sooner while catching up) is not in these builds; it only
  changes how long a validator that is behind waits. The classical recheck
  further down is the exception and names its own commits.
- **How.** 120 s per open-loop step, 5,000 senders, no-op, ERC-20 transfer
  and CLOB workloads. AppHash agreement is one check per network after its
  last step: the block hash and state root at the highest height every node
  has must be equal on all six validators and the follower. It therefore
  covers every step of that network, and a failure marks all of them.
  "Follower keeps up" is per step.
- **Wire bytes** are sealed SecretConnection frames written by all six
  validators, divided by included transactions. The pods cannot run
  `iptables`, so this replaces the packet counters of the 8-vCPU run; it
  excludes TCP/IP headers and includes frame padding (see "The 1,044 B
  frame"). Raw results are in `pq-bytes/harbor/`.

### Highest step that passed

Highest offered rate with included ≥ 99% of offered, p99 finality under 2 s,
the follower keeping up and AppHash agreement. "≥" means the top step run
passed, so the knee is above it and was not found.

| Variant | Tx B (no-op) | no-op: tx/s, wire B/tx, p99 ms | ERC-20 | CLOB |
|---|---:|---|---|---|
| ML-DSA-44 | 2,491 | 16,000, 16,362, 1,011 | 14,000, 17,022, 1,691 | 12,000, 17,047, 1,410 |
| ML-DSA-44, re-fetching (baseline) | 2,491 | ≥ 8,000, 33,141, 571 | ≥ 8,000, 33,963, 495 | ≥ 8,000, 33,662, 668 |
| FN-DSA-512 | 737 | ≥ 40,000, 4,986, 1,787 | 28,000, 5,614, 779 | ≥ 32,000, 5,340, 1,724 |
| ML-DSA-44 batch 16 | 350 | ≥ 40,000, 2,652, 731 | ≥ 32,000, 3,194, 643 | ≥ 32,000, 2,983, 950 |
| ML-DSA-44 batch 64 | 307 | ≥ 21,000, 2,760, 524 | ≥ 21,000, 3,190, 522 | ≥ 21,000, 2,994, 743 |
| SLH-DSA-128s | 7,927 | ≥ 5,000, 52,356, 914 | ≥ 1,500, 61,033, 487 | not run |
| SLH-DSA-128s batch 16 | 690 | ≥ 12,000, 5,804, 784 | ≥ 12,000, 6,258, 743 | ≥ 12,000, 6,031, 956 |
| SLH-DSA-128s batch 64 | 427 | 20,000, 3,312, 1,426 | ≥ 12,000, 4,432, 694 | ≥ 12,000, 4,225, 781 |
| secp256k1 (classical) | 109 | ≥ 28,000, 1,075, 553 | ≥ 28,000, 1,515, 582 | ≥ 28,000, 1,306, 821 |

- **ML-DSA-44 with the fix carries 16,000 tx/s of no-ops, 14,000 of ERC-20
  and 12,000 of CLOB** at 16 to 17 kB on the wire per transaction. The
  next step up fails on p99 (2.7 s to 3.2 s), not on inclusion. On 8 vCPU
  the same variant stalled near 2,000: that was CPU.
- **The fix halves ML-DSA wire bytes**: 34,106 to 18,406 B/tx at 6,000 tx/s
  no-op. `GET_BLOCK` falls from 17,412 to 2,484 B/tx, seven copies to the
  one the follower needs.
- **SLH-DSA-128s is viable on bytes at low rates and not on signing.** It
  held every step run, up to 5,000 tx/s no-op at 52 kB/tx on the wire and
  p99 0.9 s, using 33 validator cores. Each signature costs the sender
  0.22 core-seconds, so 5,000 tx/s needs 1,100 signing cores somewhere.
  ERC-20 was run to 1,500 tx/s only and CLOB not at all, because presigning
  one 120 s step at 5,000 tx/s takes 25 minutes of all 96 cores.
- **Batching is the largest byte cut that keeps the FIPS schemes.** At
  6,000 tx/s no-op, wire B/tx: ML-DSA 18,406; ML-DSA batch 16 5,260; batch
  64 5,008; SLH-DSA batch 16 7,357; batch 64 5,698; FN-DSA-512 7,612.
  A batched ML-DSA transaction is 350 B (16) or 307 B (64) against 2,491;
  SLH-DSA 690 B and 420 B against 7,927.
- **Signing amortisation** (sender core-µs per transaction, range over all
  steps): ML-DSA 270 to 990 unbatched (it moves with what else the pod is
  running), 72 to 97 at batch 16, 42 to 66 at batch 64; SLH-DSA 220,000 to
  227,000 unbatched, 13,950 to 14,020 at batch 16, 3,500 to 4,700 at batch
  64.
- **Latency.** p50 finality is 206 to 498 ms for every batched
  cell, the same as unbatched. The harness signs batches ahead of time, so
  this excludes the time a real sender waits to fill a batch (N divided by
  its send rate).
- **ML-DSA batch 64 saves only 5% to 10% on the wire over batch 16**
  (5,008 against 5,260 B/tx at 6,000 tx/s, 2,760 against 3,071 at 21,000):
  at 300 to 350 B per transaction the votes, QCs and frame padding
  dominate, not the signature. For SLH-DSA the larger batch still matters,
  23% to 31%.
- **SLH-DSA batch 64 knees at 20,000 tx/s no-op** (3.3 kB/tx, p99 1.4 s).
  At 24,000 it includes 22,600 with p99 7 s and 80 of 96 cores busy in the
  validators: the limit there is this host's CPU, not bytes.
- FN-DSA-512 and ML-DSA batch 16 passed 40,000 tx/s no-op at 5.0 and
  2.7 kB/tx; their knees were not found.

### Flagged cells

- **AppHash disagreement, one network.** ML-DSA-44 batch 16, no-op, N=6 and
  a follower, steps 24,000 to 40,000 tx/s, checked at height 3,538, fix
  commit `17cf65ea19b69b1bc395e9da01897dc0701fa1be`. The first four steps
  included everything offered; at 40,000 a lane mempool filled, the RPC
  refused 1,632,830 transactions, nonces arrived out of order ("bad nonce:
  got 625, want 601") and 1,797,321 of 4,800,000 were included. All five
  steps are marked "no" because the check is per network. Which nodes
  differed and from which height is not known: the node logs were deleted
  to free a full disk before they were read. A second network at 32,000,
  36,000 and 40,000 tx/s with logs kept included 99.5% at 40,000 and
  agreed at height 2,027, so the fault needs the overload. Both networks
  are in the table. The cause is most likely in the batching prototype,
  which keeps a batch's signed root in each validator's memory when the
  first transaction of the batch arrives; a validator that refuses or
  never sees that transaction cannot authorize the rest, and the others
  can. That is a consensus fault and is why the prototype must not ship
  (see section 4 and the findings table). No unbatched cell disagreed.
- **Follower behind at one sample**: FN-DSA-512, ERC-20, 18,000 tx/s (the
  20,000 to 28,000 steps of the same variant passed), and SLH-DSA batch
  64, no-op, 24,000 and 28,000 tx/s, both overloaded. AppHash agreed in
  all three networks.
- ML-DSA-44 at 18,000 to 24,000 tx/s no-op and the top steps of ERC-20 and
  CLOB are overloaded (p99 over 2 s); they are kept in the table.

### Every cell

"Proposal copies" is lane-proposal stream bytes per transaction divided by
the transaction size. In/out per validator are means over the six
validators of sealed bytes divided by included transactions. Sign core-µs
is sender CPU per transaction while presigning. A variant and rate that
appears twice was run in two networks.

| Workload | Variant | Offered tx/s | Included tx/s | Tx B | Wire B/tx | Proposal copies | GET_BLOCK B/tx | Out B/tx per validator | In B/tx per validator | p50 ms | p99 ms | Validator cores | Sign core-µs/tx | AppHash agrees | Follower keeps up |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| noop | ML-DSA-44 | 4,000 | 3,990 | 2,491 | 19,859 | 5.3 | 2,482 | 3,298 | 2,869 | 231 | 365 | 10.0 | 697 | yes | yes |
| noop | ML-DSA-44 | 6,000 | 5,974 | 2,491 | 18,406 | 5.2 | 2,484 | 3,060 | 2,632 | 275 | 512 | 14.6 | 696 | yes | yes |
| noop | ML-DSA-44 | 8,000 | 7,976 | 2,491 | 17,557 | 5.1 | 2,479 | 2,920 | 2,495 | 300 | 549 | 18.6 | 690 | yes | yes |
| noop | ML-DSA-44 | 10,000 | 9,981 | 2,491 | 17,125 | 5.1 | 2,507 | 2,850 | 2,425 | 324 | 611 | 23.4 | 693 | yes | yes |
| noop | ML-DSA-44 | 12,000 | 11,951 | 2,491 | 16,848 | 5.1 | 2,484 | 2,804 | 2,378 | 329 | 964 | 28.0 | 697 | yes | yes |
| noop | ML-DSA-44 | 14,000 | 13,897 | 2,491 | 16,622 | 5.1 | 2,487 | 2,767 | 2,342 | 362 | 1,343 | 32.9 | 696 | yes | yes |
| noop | ML-DSA-44 | 16,000 | 15,949 | 2,492 | 16,362 | 5.0 | 2,475 | 2,724 | 2,301 | 381 | 1,011 | 38.2 | 705 | yes | yes |
| noop | ML-DSA-44 | 18,000 | 17,813 | 2,492 | 16,275 | 5.0 | 2,470 | 2,711 | 2,285 | 911 | 3,189 | 43.3 | 699 | yes | yes |
| noop | ML-DSA-44 | 20,000 | 19,743 | 2,492 | 16,359 | 5.1 | 2,518 | 2,725 | 2,290 | 1,574 | 7,711 | 47.8 | 699 | yes | yes |
| noop | ML-DSA-44 | 22,000 | 13,372 | 2,492 | 28,864 | 9.4 | 4,492 | 4,809 | 4,122 | 6,159 | 41,356 | 42.8 | 718 | yes | yes |
| noop | ML-DSA-44 | 24,000 | 13,580 | 2,492 | 29,924 | 9.7 | 4,818 | 4,986 | 4,291 | 8,390 | 48,732 | 44.3 | 991 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 2,000 | 1,993 | 2,491 | 41,058 | 5.6 | 17,461 | 6,820 | 6,383 | 244 | 459 | 6.3 | 319 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 3,000 | 2,993 | 2,491 | 37,533 | 5.4 | 17,393 | 6,239 | 5,808 | 256 | 479 | 8.7 | 286 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 4,000 | 3,989 | 2,491 | 35,808 | 5.3 | 17,388 | 5,956 | 5,526 | 245 | 482 | 10.8 | 368 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 5,000 | 4,981 | 2,491 | 34,749 | 5.2 | 17,354 | 5,782 | 5,354 | 274 | 504 | 13.3 | 322 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 6,000 | 5,985 | 2,491 | 34,106 | 5.2 | 17,412 | 5,676 | 5,248 | 287 | 515 | 15.8 | 330 | yes | yes |
| noop | ML-DSA-44, re-fetching (baseline) | 8,000 | 7,971 | 2,491 | 33,141 | 5.1 | 17,357 | 5,518 | 5,092 | 313 | 571 | 21.0 | 330 | yes | yes |
| noop | FN-DSA-512 | 6,000 | 5,989 | 737 | 7,612 | 5.6 | 738 | 1,261 | 1,132 | 223 | 464 | 6.5 | 421 | yes | yes |
| noop | FN-DSA-512 | 9,000 | 8,989 | 737 | 6,602 | 5.4 | 738 | 1,095 | 967 | 261 | 477 | 8.9 | 414 | yes | yes |
| noop | FN-DSA-512 | 12,000 | 11,966 | 737 | 6,104 | 5.3 | 740 | 1,013 | 885 | 271 | 496 | 11.1 | 417 | yes | yes |
| noop | FN-DSA-512 | 15,000 | 14,976 | 737 | 5,759 | 5.3 | 736 | 957 | 830 | 279 | 505 | 13.5 | 424 | yes | yes |
| noop | FN-DSA-512 | 18,000 | 17,959 | 738 | 5,585 | 5.2 | 742 | 928 | 801 | 289 | 524 | 15.9 | 425 | yes | yes |
| noop | FN-DSA-512 | 21,000 | 20,938 | 738 | 5,424 | 5.2 | 738 | 902 | 775 | 309 | 585 | 18.2 | 428 | yes | yes |
| noop | FN-DSA-512 | 24,000 | 23,933 | 738 | 5,294 | 5.1 | 735 | 880 | 754 | 267 | 434 | 20.7 | 417 | yes | yes |
| noop | FN-DSA-512 | 28,000 | 27,910 | 738 | 5,181 | 5.1 | 735 | 862 | 736 | 281 | 474 | 24.0 | 428 | yes | yes |
| noop | FN-DSA-512 | 32,000 | 31,896 | 738 | 5,131 | 5.1 | 740 | 854 | 727 | 301 | 601 | 27.3 | 434 | yes | yes |
| noop | FN-DSA-512 | 36,000 | 35,936 | 738 | 5,045 | 5.1 | 738 | 839 | 713 | 377 | 971 | 30.2 | 436 | yes | yes |
| noop | FN-DSA-512 | 40,000 | 39,912 | 738 | 4,986 | 5.1 | 736 | 830 | 704 | 379 | 1,787 | 34.4 | 437 | yes | yes |
| noop | ML-DSA-44 batch 16 | 6,000 | 5,990 | 350 | 5,260 | 6.4 | 355 | 870 | 805 | 209 | 339 | 6.0 | 90 | yes | yes |
| noop | ML-DSA-44 batch 16 | 9,000 | 8,980 | 355 | 4,257 | 5.9 | 359 | 705 | 641 | 222 | 455 | 8.2 | 75 | yes | yes |
| noop | ML-DSA-44 batch 16 | 12,000 | 11,985 | 351 | 3,728 | 5.7 | 355 | 618 | 555 | 239 | 477 | 10.0 | 75 | yes | yes |
| noop | ML-DSA-44 batch 16 | 15,000 | 14,978 | 353 | 3,431 | 5.6 | 357 | 569 | 506 | 252 | 486 | 12.2 | 89 | yes | yes |
| noop | ML-DSA-44 batch 16 | 18,000 | 17,957 | 351 | 3,204 | 5.5 | 355 | 531 | 470 | 277 | 524 | 14.2 | 86 | yes | yes |
| noop | ML-DSA-44 batch 16 | 21,000 | 20,971 | 353 | 3,071 | 5.4 | 358 | 510 | 448 | 293 | 544 | 16.3 | 87 | yes | yes |
| noop | ML-DSA-44 batch 16 | 24,000 | 23,970 | 351 | 2,951 | 5.4 | 355 | 490 | 429 | 273 | 546 | 18.6 | 89 | **no** | yes |
| noop | ML-DSA-44 batch 16 | 28,000 | 27,942 | 351 | 2,846 | 5.3 | 355 | 473 | 411 | 282 | 575 | 21.5 | 86 | **no** | yes |
| noop | ML-DSA-44 batch 16 | 32,000 | 31,948 | 351 | 2,754 | 5.3 | 354 | 458 | 397 | 316 | 629 | 24.2 | 85 | **no** | yes |
| noop | ML-DSA-44 batch 16 | 32,000 | 31,938 | 351 | 2,748 | 5.3 | 353 | 457 | 396 | 285 | 589 | 23.6 | 81 | yes | yes |
| noop | ML-DSA-44 batch 16 | 36,000 | 35,920 | 351 | 2,692 | 5.3 | 355 | 447 | 386 | 342 | 687 | 26.7 | 89 | **no** | yes |
| noop | ML-DSA-44 batch 16 | 36,000 | 35,830 | 351 | 2,700 | 5.3 | 355 | 449 | 388 | 350 | 652 | 26.7 | 72 | yes | yes |
| noop | ML-DSA-44 batch 16 | 40,000 | 14,974 | 351 | 2,989 | 6.0 | 406 | 497 | 427 | 366 | 797 | 15.9 | 89 | **no** | yes |
| noop | ML-DSA-44 batch 16 | 40,000 | 39,816 | 351 | 2,652 | 5.3 | 356 | 441 | 380 | 343 | 731 | 29.2 | 74 | yes | yes |
| noop | ML-DSA-44 batch 64 | 6,000 | 5,986 | 307 | 5,008 | 6.6 | 313 | 828 | 770 | 216 | 348 | 5.6 | 63 | yes | yes |
| noop | ML-DSA-44 batch 64 | 9,000 | 8,977 | 305 | 3,963 | 6.1 | 308 | 656 | 600 | 246 | 471 | 7.7 | 42 | yes | yes |
| noop | ML-DSA-44 batch 64 | 12,000 | 11,972 | 303 | 3,418 | 5.8 | 306 | 566 | 512 | 290 | 481 | 9.2 | 42 | yes | yes |
| noop | ML-DSA-44 batch 64 | 15,000 | 14,960 | 305 | 3,123 | 5.7 | 310 | 517 | 463 | 305 | 498 | 11.0 | 48 | yes | yes |
| noop | ML-DSA-44 batch 64 | 18,000 | 17,933 | 304 | 2,919 | 5.6 | 307 | 484 | 430 | 278 | 503 | 13.1 | 48 | yes | yes |
| noop | ML-DSA-44 batch 64 | 21,000 | 20,939 | 303 | 2,760 | 5.5 | 305 | 458 | 405 | 317 | 524 | 14.6 | 49 | yes | yes |
| noop | SLH-DSA-128s | 250 | 249 | 7,927 | 120,780 | 6.3 | 7,953 | 19,998 | 18,539 | 270 | 454 | 2.6 | 220,705 | yes | yes |
| noop | SLH-DSA-128s | 500 | 499 | 7,927 | 85,636 | 5.7 | 7,936 | 14,196 | 12,793 | 198 | 305 | 4.3 | 220,329 | yes | yes |
| noop | SLH-DSA-128s | 1,000 | 998 | 7,927 | 67,060 | 5.4 | 7,917 | 11,135 | 9,761 | 225 | 437 | 7.3 | 220,301 | yes | yes |
| noop | SLH-DSA-128s | 1,500 | 1,497 | 7,927 | 60,703 | 5.2 | 7,877 | 10,089 | 8,730 | 223 | 350 | 10.3 | 220,160 | yes | yes |
| noop | SLH-DSA-128s | 2,000 | 1,995 | 7,927 | 57,809 | 5.2 | 7,906 | 9,613 | 8,253 | 259 | 474 | 13.3 | 224,558 | yes | yes |
| noop | SLH-DSA-128s | 3,000 | 2,991 | 7,927 | 54,677 | 5.1 | 7,888 | 9,098 | 7,746 | 253 | 391 | 19.5 | 220,320 | yes | yes |
| noop | SLH-DSA-128s | 4,000 | 3,993 | 7,927 | 53,020 | 5.1 | 7,925 | 8,826 | 7,481 | 288 | 536 | 25.9 | 220,422 | yes | yes |
| noop | SLH-DSA-128s | 5,000 | 4,985 | 7,927 | 52,356 | 5.1 | 7,915 | 8,717 | 7,364 | 305 | 914 | 32.8 | 220,283 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 2,000 | 1,997 | 690 | 13,481 | 7.1 | 700 | 2,229 | 2,096 | 209 | 337 | 7.9 | 13,962 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 4,000 | 3,994 | 690 | 8,879 | 6.1 | 697 | 1,471 | 1,346 | 255 | 502 | 14.5 | 14,022 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 6,000 | 5,981 | 690 | 7,357 | 5.7 | 698 | 1,220 | 1,097 | 286 | 553 | 21.4 | 13,956 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 8,000 | 7,975 | 690 | 6,571 | 5.5 | 694 | 1,091 | 969 | 331 | 624 | 28.5 | 13,966 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 10,000 | 9,973 | 690 | 6,114 | 5.4 | 697 | 1,015 | 894 | 340 | 688 | 35.4 | 13,956 | yes | yes |
| noop | SLH-DSA-128s batch 16 | 12,000 | 11,946 | 690 | 5,804 | 5.3 | 694 | 964 | 844 | 374 | 784 | 42.6 | 13,954 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 2,000 | 1,996 | 427 | 11,834 | 8.4 | 438 | 1,955 | 1,867 | 227 | 453 | 7.6 | 4,683 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 4,000 | 3,989 | 416 | 7,203 | 6.8 | 425 | 1,192 | 1,113 | 275 | 503 | 13.9 | 4,682 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 6,000 | 5,983 | 420 | 5,698 | 6.2 | 426 | 944 | 867 | 349 | 551 | 20.7 | 4,665 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 8,000 | 7,975 | 387 | 4,718 | 5.9 | 392 | 782 | 712 | 312 | 567 | 27.0 | 3,508 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 10,000 | 9,955 | 395 | 4,299 | 5.7 | 398 | 713 | 642 | 309 | 604 | 34.0 | 3,993 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 12,000 | 11,964 | 397 | 4,013 | 5.6 | 404 | 666 | 595 | 345 | 679 | 40.5 | 3,898 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 16,000 | 15,948 | 387 | 3,524 | 5.4 | 390 | 585 | 517 | 456 | 937 | 53.9 | 3,517 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 20,000 | 19,907 | 393 | 3,312 | 5.3 | 396 | 550 | 481 | 603 | 1,426 | 68.1 | 3,740 | yes | yes |
| noop | SLH-DSA-128s batch 64 | 24,000 | 22,602 | 388 | 3,292 | 5.2 | 381 | 548 | 477 | 2,710 | 7,095 | 79.6 | 3,506 | yes | **no** |
| noop | SLH-DSA-128s batch 64 | 28,000 | 21,744 | 392 | 3,741 | 5.2 | 317 | 623 | 552 | 17,407 | 27,748 | 81.8 | 3,676 | yes | **no** |
| noop | secp256k1 (classical) | 8,000 | 7,979 | 109 | 1,987 | 5.2 | 113 | 327 | 309 | 227 | 467 | 7.3 | 180 | yes | yes |
| noop | secp256k1 (classical) | 12,000 | 11,978 | 109 | 1,560 | 5.2 | 112 | 257 | 239 | 266 | 489 | 10.4 | 182 | yes | yes |
| noop | secp256k1 (classical) | 16,000 | 15,971 | 109 | 1,356 | 5.2 | 113 | 223 | 205 | 281 | 501 | 13.2 | 182 | yes | yes |
| noop | secp256k1 (classical) | 20,000 | 19,937 | 110 | 1,230 | 5.2 | 113 | 203 | 184 | 270 | 519 | 16.2 | 182 | yes | yes |
| noop | secp256k1 (classical) | 24,000 | 23,923 | 110 | 1,132 | 5.1 | 112 | 187 | 168 | 268 | 493 | 19.4 | 183 | yes | yes |
| noop | secp256k1 (classical) | 28,000 | 27,925 | 110 | 1,075 | 5.1 | 112 | 178 | 159 | 303 | 553 | 21.8 | 183 | yes | yes |
| erc20 | ML-DSA-44 | 4,000 | 3,989 | 2,560 | 20,302 | 5.3 | 2,549 | 3,372 | 2,932 | 224 | 343 | 10.7 | 685 | yes | yes |
| erc20 | ML-DSA-44 | 6,000 | 5,984 | 2,560 | 18,823 | 5.2 | 2,560 | 3,129 | 2,690 | 243 | 386 | 15.4 | 681 | yes | yes |
| erc20 | ML-DSA-44 | 8,000 | 7,981 | 2,560 | 18,035 | 5.1 | 2,559 | 3,000 | 2,562 | 312 | 562 | 20.0 | 682 | yes | yes |
| erc20 | ML-DSA-44 | 8,000 | 7,987 | 2,560 | 18,036 | 5.1 | 2,558 | 3,000 | 2,562 | 264 | 438 | 20.2 | 685 | yes | yes |
| erc20 | ML-DSA-44 | 10,000 | 9,981 | 2,560 | 17,555 | 5.1 | 2,557 | 2,921 | 2,484 | 307 | 733 | 25.1 | 681 | yes | yes |
| erc20 | ML-DSA-44 | 10,000 | 9,975 | 2,560 | 17,453 | 5.1 | 2,538 | 2,904 | 2,470 | 316 | 626 | 25.2 | 682 | yes | yes |
| erc20 | ML-DSA-44 | 12,000 | 11,948 | 2,560 | 17,280 | 5.1 | 2,553 | 2,876 | 2,438 | 333 | 660 | 30.1 | 681 | yes | yes |
| erc20 | ML-DSA-44 | 12,000 | 11,965 | 2,560 | 17,192 | 5.1 | 2,546 | 2,862 | 2,426 | 358 | 916 | 30.3 | 679 | yes | yes |
| erc20 | ML-DSA-44 | 14,000 | 13,922 | 2,560 | 17,003 | 5.1 | 2,544 | 2,831 | 2,394 | 379 | 1,916 | 35.4 | 682 | yes | yes |
| erc20 | ML-DSA-44 | 14,000 | 13,939 | 2,560 | 17,022 | 5.1 | 2,549 | 2,834 | 2,397 | 400 | 1,691 | 35.9 | 677 | yes | yes |
| erc20 | ML-DSA-44 | 16,000 | 15,919 | 2,561 | 16,750 | 5.0 | 2,550 | 2,789 | 2,352 | 842 | 2,841 | 41.5 | 678 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 2,000 | 1,995 | 2,560 | 41,856 | 5.6 | 17,931 | 6,953 | 6,506 | 213 | 343 | 6.6 | 290 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 3,000 | 2,992 | 2,560 | 38,370 | 5.3 | 17,861 | 6,379 | 5,937 | 233 | 474 | 9.2 | 342 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 4,000 | 3,994 | 2,560 | 36,557 | 5.3 | 17,831 | 6,080 | 5,641 | 262 | 485 | 11.4 | 283 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 5,000 | 4,988 | 2,560 | 35,451 | 5.2 | 17,785 | 5,898 | 5,461 | 267 | 503 | 14.0 | 291 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 6,000 | 5,985 | 2,560 | 34,841 | 5.2 | 17,849 | 5,798 | 5,360 | 288 | 523 | 16.7 | 314 | yes | yes |
| erc20 | ML-DSA-44, re-fetching (baseline) | 8,000 | 7,978 | 2,560 | 33,963 | 5.1 | 17,851 | 5,654 | 5,217 | 267 | 495 | 22.1 | 587 | yes | yes |
| erc20 | FN-DSA-512 | 6,000 | 5,991 | 806 | 8,025 | 5.6 | 807 | 1,330 | 1,189 | 206 | 325 | 7.4 | 409 | yes | yes |
| erc20 | FN-DSA-512 | 9,000 | 8,976 | 806 | 7,023 | 5.4 | 808 | 1,165 | 1,025 | 230 | 362 | 10.2 | 408 | yes | yes |
| erc20 | FN-DSA-512 | 12,000 | 11,978 | 806 | 6,488 | 5.3 | 805 | 1,077 | 938 | 244 | 380 | 12.7 | 431 | yes | yes |
| erc20 | FN-DSA-512 | 15,000 | 14,958 | 806 | 6,179 | 5.2 | 802 | 1,027 | 888 | 294 | 524 | 15.5 | 406 | yes | yes |
| erc20 | FN-DSA-512 | 16,000 | 15,942 | 807 | 6,134 | 5.2 | 814 | 1,019 | 880 | 297 | 532 | 16.5 | 407 | yes | yes |
| erc20 | FN-DSA-512 | 18,000 | 17,707 | 807 | 6,074 | 5.3 | 813 | 1,010 | 870 | 294 | 558 | 18.4 | 406 | yes | **no** |
| erc20 | FN-DSA-512 | 20,000 | 19,961 | 807 | 5,902 | 5.2 | 810 | 981 | 842 | 264 | 410 | 20.6 | 407 | yes | yes |
| erc20 | FN-DSA-512 | 21,000 | 20,933 | 807 | 5,867 | 5.2 | 809 | 976 | 837 | 339 | 564 | 21.1 | 409 | yes | yes |
| erc20 | FN-DSA-512 | 24,000 | 23,958 | 807 | 5,743 | 5.2 | 808 | 955 | 817 | 297 | 561 | 24.3 | 406 | yes | yes |
| erc20 | FN-DSA-512 | 28,000 | 27,926 | 807 | 5,614 | 5.1 | 808 | 934 | 796 | 342 | 779 | 27.7 | 406 | yes | yes |
| erc20 | FN-DSA-512 | 32,000 | 31,916 | 807 | 5,512 | 5.1 | 806 | 917 | 779 | 318 | 4,565 | 32.3 | 407 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 6,000 | 5,991 | 420 | 5,646 | 6.2 | 424 | 934 | 858 | 206 | 326 | 6.8 | 97 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 9,000 | 8,979 | 425 | 4,697 | 5.8 | 429 | 778 | 702 | 219 | 362 | 9.5 | 79 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 12,000 | 11,976 | 420 | 4,146 | 5.6 | 423 | 687 | 613 | 231 | 378 | 11.7 | 78 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 15,000 | 14,978 | 423 | 3,857 | 5.5 | 427 | 640 | 566 | 255 | 488 | 14.2 | 85 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 16,000 | 15,963 | 421 | 3,764 | 5.5 | 424 | 625 | 551 | 249 | 451 | 15.2 | 84 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 18,000 | 17,931 | 421 | 3,643 | 5.4 | 423 | 605 | 531 | 276 | 556 | 16.8 | 81 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 20,000 | 19,953 | 421 | 3,538 | 5.4 | 425 | 587 | 514 | 284 | 544 | 18.8 | 76 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 21,000 | 20,929 | 423 | 3,507 | 5.4 | 426 | 582 | 508 | 286 | 572 | 19.4 | 86 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 24,000 | 23,953 | 421 | 3,383 | 5.3 | 427 | 562 | 489 | 294 | 544 | 21.6 | 77 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 28,000 | 27,905 | 421 | 3,271 | 5.3 | 424 | 543 | 470 | 313 | 627 | 25.0 | 78 | yes | yes |
| erc20 | ML-DSA-44 batch 16 | 32,000 | 31,904 | 421 | 3,194 | 5.2 | 426 | 531 | 458 | 316 | 643 | 28.9 | 78 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 6,000 | 5,992 | 376 | 5,417 | 6.3 | 381 | 896 | 827 | 206 | 317 | 6.4 | 64 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 9,000 | 8,981 | 374 | 4,379 | 5.9 | 379 | 725 | 658 | 219 | 359 | 8.9 | 45 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 12,000 | 11,968 | 372 | 3,830 | 5.6 | 374 | 635 | 569 | 227 | 360 | 10.9 | 44 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 15,000 | 14,944 | 374 | 3,549 | 5.5 | 375 | 588 | 523 | 257 | 487 | 13.2 | 51 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 18,000 | 17,934 | 373 | 3,328 | 5.4 | 374 | 552 | 487 | 334 | 542 | 15.4 | 52 | yes | yes |
| erc20 | ML-DSA-44 batch 64 | 21,000 | 20,953 | 372 | 3,190 | 5.4 | 378 | 530 | 464 | 279 | 522 | 17.7 | 61 | yes | yes |
| erc20 | SLH-DSA-128s | 250 | 249 | 7,996 | 121,362 | 6.2 | 7,995 | 20,095 | 18,638 | 289 | 444 | 2.7 | 220,804 | yes | yes |
| erc20 | SLH-DSA-128s | 500 | 499 | 7,996 | 85,415 | 5.7 | 7,974 | 14,157 | 12,749 | 198 | 320 | 4.5 | 220,372 | yes | yes |
| erc20 | SLH-DSA-128s | 1,000 | 998 | 7,996 | 67,398 | 5.3 | 7,948 | 11,191 | 9,812 | 238 | 461 | 7.5 | 220,413 | yes | yes |
| erc20 | SLH-DSA-128s | 1,500 | 1,495 | 7,996 | 61,033 | 5.2 | 7,933 | 10,143 | 8,775 | 318 | 487 | 10.6 | 227,214 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 2,000 | 1,992 | 760 | 14,006 | 6.9 | 771 | 2,317 | 2,171 | 247 | 457 | 8.2 | 13,978 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 4,000 | 3,992 | 760 | 9,328 | 6.0 | 771 | 1,546 | 1,408 | 267 | 508 | 15.0 | 13,962 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 6,000 | 5,978 | 760 | 7,772 | 5.6 | 763 | 1,289 | 1,155 | 306 | 554 | 22.2 | 13,962 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 8,000 | 7,978 | 760 | 7,023 | 5.5 | 767 | 1,166 | 1,032 | 289 | 574 | 29.6 | 13,953 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 10,000 | 9,968 | 760 | 6,538 | 5.4 | 765 | 1,086 | 953 | 335 | 699 | 36.9 | 13,952 | yes | yes |
| erc20 | SLH-DSA-128s batch 16 | 12,000 | 11,944 | 760 | 6,258 | 5.3 | 791 | 1,040 | 907 | 375 | 743 | 44.4 | 13,951 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 2,000 | 1,996 | 496 | 12,166 | 7.9 | 505 | 2,011 | 1,910 | 206 | 324 | 8.0 | 4,678 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 4,000 | 3,985 | 486 | 7,604 | 6.5 | 490 | 1,259 | 1,168 | 241 | 463 | 14.5 | 4,677 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 6,000 | 5,987 | 489 | 6,133 | 6.0 | 500 | 1,016 | 927 | 289 | 539 | 21.6 | 4,666 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 8,000 | 7,990 | 456 | 5,137 | 5.8 | 460 | 852 | 770 | 286 | 547 | 28.3 | 3,504 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 10,000 | 9,962 | 464 | 4,727 | 5.6 | 469 | 784 | 702 | 296 | 600 | 35.5 | 3,739 | yes | yes |
| erc20 | SLH-DSA-128s batch 64 | 12,000 | 11,959 | 466 | 4,432 | 5.5 | 472 | 736 | 653 | 358 | 694 | 42.7 | 3,903 | yes | yes |
| erc20 | secp256k1 (classical) | 8,000 | 7,974 | 179 | 2,466 | 5.2 | 184 | 406 | 377 | 257 | 490 | 9.3 | 82 | yes | yes |
| erc20 | secp256k1 (classical) | 12,000 | 11,971 | 179 | 2,009 | 5.1 | 182 | 331 | 302 | 261 | 500 | 13.3 | 82 | yes | yes |
| erc20 | secp256k1 (classical) | 16,000 | 15,934 | 179 | 1,799 | 5.1 | 183 | 297 | 267 | 294 | 527 | 17.0 | 82 | yes | yes |
| erc20 | secp256k1 (classical) | 20,000 | 19,951 | 180 | 1,654 | 5.1 | 183 | 274 | 243 | 275 | 527 | 20.9 | 82 | yes | yes |
| erc20 | secp256k1 (classical) | 24,000 | 23,941 | 180 | 1,569 | 5.1 | 183 | 260 | 229 | 294 | 556 | 24.9 | 82 | yes | yes |
| erc20 | secp256k1 (classical) | 28,000 | 27,883 | 180 | 1,515 | 5.1 | 183 | 251 | 220 | 311 | 582 | 28.3 | 82 | yes | yes |
| clob | ML-DSA-44 | 4,000 | 3,984 | 2,527 | 20,141 | 5.3 | 2,520 | 3,345 | 2,908 | 264 | 501 | 13.5 | 694 | yes | yes |
| clob | ML-DSA-44 | 6,000 | 5,984 | 2,527 | 18,614 | 5.2 | 2,527 | 3,095 | 2,659 | 350 | 605 | 20.1 | 687 | yes | yes |
| clob | ML-DSA-44 | 8,000 | 7,960 | 2,527 | 17,874 | 5.1 | 2,545 | 2,974 | 2,540 | 338 | 686 | 27.0 | 685 | yes | yes |
| clob | ML-DSA-44 | 8,000 | 7,976 | 2,527 | 17,895 | 5.1 | 2,552 | 2,977 | 2,543 | 303 | 571 | 25.9 | 684 | yes | yes |
| clob | ML-DSA-44 | 10,000 | 9,954 | 2,527 | 17,289 | 5.1 | 2,510 | 2,878 | 2,447 | 362 | 1,334 | 33.8 | 682 | yes | yes |
| clob | ML-DSA-44 | 10,000 | 9,977 | 2,527 | 17,257 | 5.1 | 2,509 | 2,872 | 2,442 | 332 | 716 | 33.1 | 682 | yes | yes |
| clob | ML-DSA-44 | 12,000 | 11,956 | 2,527 | 17,000 | 5.1 | 2,513 | 2,830 | 2,400 | 430 | 1,807 | 40.2 | 682 | yes | yes |
| clob | ML-DSA-44 | 12,000 | 11,957 | 2,527 | 17,047 | 5.1 | 2,521 | 2,837 | 2,406 | 353 | 1,410 | 40.7 | 679 | yes | yes |
| clob | ML-DSA-44 | 14,000 | 13,941 | 2,527 | 16,762 | 5.1 | 2,514 | 2,791 | 2,361 | 536 | 2,743 | 47.9 | 682 | yes | yes |
| clob | ML-DSA-44 | 14,000 | 13,910 | 2,527 | 16,840 | 5.1 | 2,517 | 2,804 | 2,371 | 472 | 2,132 | 48.3 | 679 | yes | yes |
| clob | ML-DSA-44 | 16,000 | 15,815 | 2,528 | 16,492 | 5.0 | 2,500 | 2,750 | 2,319 | 1,488 | 3,199 | 53.2 | 679 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 2,000 | 1,994 | 2,527 | 41,426 | 5.6 | 17,689 | 6,881 | 6,439 | 229 | 362 | 8.1 | 272 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 3,000 | 2,994 | 2,527 | 37,994 | 5.4 | 17,639 | 6,316 | 5,879 | 270 | 499 | 11.7 | 276 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 4,000 | 3,993 | 2,527 | 36,272 | 5.3 | 17,665 | 6,033 | 5,597 | 284 | 517 | 15.0 | 341 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 5,000 | 4,980 | 2,527 | 35,178 | 5.2 | 17,575 | 5,853 | 5,420 | 302 | 536 | 18.0 | 270 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 6,000 | 5,980 | 2,527 | 34,529 | 5.2 | 17,634 | 5,747 | 5,312 | 344 | 580 | 21.7 | 295 | yes | yes |
| clob | ML-DSA-44, re-fetching (baseline) | 8,000 | 7,984 | 2,527 | 33,662 | 5.1 | 17,686 | 5,604 | 5,171 | 330 | 668 | 29.2 | 365 | yes | yes |
| clob | FN-DSA-512 | 6,000 | 5,982 | 773 | 7,814 | 5.6 | 772 | 1,295 | 1,159 | 286 | 502 | 11.3 | 409 | yes | yes |
| clob | FN-DSA-512 | 9,000 | 8,985 | 773 | 6,822 | 5.4 | 778 | 1,132 | 997 | 318 | 534 | 16.8 | 408 | yes | yes |
| clob | FN-DSA-512 | 12,000 | 11,949 | 773 | 6,299 | 5.3 | 772 | 1,046 | 912 | 341 | 583 | 22.2 | 406 | yes | yes |
| clob | FN-DSA-512 | 15,000 | 14,931 | 773 | 5,998 | 5.2 | 771 | 996 | 863 | 347 | 632 | 26.5 | 407 | yes | yes |
| clob | FN-DSA-512 | 16,000 | 15,959 | 774 | 5,935 | 5.2 | 775 | 986 | 852 | 341 | 625 | 27.0 | 407 | yes | yes |
| clob | FN-DSA-512 | 18,000 | 17,957 | 774 | 5,785 | 5.2 | 783 | 962 | 829 | 368 | 695 | 32.0 | 406 | yes | yes |
| clob | FN-DSA-512 | 20,000 | 19,947 | 774 | 5,674 | 5.2 | 774 | 943 | 811 | 340 | 690 | 35.3 | 406 | yes | yes |
| clob | FN-DSA-512 | 21,000 | 20,871 | 774 | 5,648 | 5.2 | 772 | 939 | 806 | 364 | 778 | 37.9 | 406 | yes | yes |
| clob | FN-DSA-512 | 24,000 | 23,873 | 774 | 5,539 | 5.1 | 771 | 921 | 788 | 440 | 857 | 43.4 | 405 | yes | yes |
| clob | FN-DSA-512 | 28,000 | 27,909 | 774 | 5,411 | 5.1 | 772 | 900 | 768 | 435 | 1,433 | 50.1 | 405 | yes | yes |
| clob | FN-DSA-512 | 32,000 | 31,815 | 774 | 5,340 | 5.1 | 771 | 889 | 756 | 504 | 1,724 | 56.0 | 406 | yes | yes |
| clob | ML-DSA-44 batch 16 | 6,000 | 5,982 | 386 | 5,480 | 6.3 | 391 | 907 | 836 | 227 | 392 | 11.0 | 92 | yes | yes |
| clob | ML-DSA-44 batch 16 | 9,000 | 8,961 | 391 | 4,499 | 5.8 | 402 | 745 | 675 | 277 | 551 | 16.0 | 78 | yes | yes |
| clob | ML-DSA-44 batch 16 | 12,000 | 11,959 | 387 | 3,944 | 5.6 | 390 | 654 | 585 | 293 | 579 | 20.9 | 77 | yes | yes |
| clob | ML-DSA-44 batch 16 | 15,000 | 14,960 | 389 | 3,659 | 5.5 | 394 | 607 | 538 | 320 | 616 | 24.9 | 84 | yes | yes |
| clob | ML-DSA-44 batch 16 | 16,000 | 15,971 | 387 | 3,563 | 5.5 | 391 | 591 | 523 | 281 | 479 | 25.7 | 82 | yes | yes |
| clob | ML-DSA-44 batch 16 | 18,000 | 17,944 | 387 | 3,433 | 5.4 | 395 | 570 | 502 | 344 | 683 | 30.4 | 88 | yes | yes |
| clob | ML-DSA-44 batch 16 | 20,000 | 19,932 | 387 | 3,321 | 5.4 | 389 | 551 | 484 | 308 | 584 | 33.2 | 74 | yes | yes |
| clob | ML-DSA-44 batch 16 | 21,000 | 20,938 | 389 | 3,295 | 5.4 | 393 | 547 | 479 | 350 | 743 | 36.1 | 88 | yes | yes |
| clob | ML-DSA-44 batch 16 | 24,000 | 23,910 | 387 | 3,172 | 5.3 | 389 | 527 | 459 | 355 | 677 | 40.6 | 75 | yes | yes |
| clob | ML-DSA-44 batch 16 | 28,000 | 27,929 | 387 | 3,071 | 5.3 | 392 | 510 | 443 | 411 | 857 | 47.2 | 76 | yes | yes |
| clob | ML-DSA-44 batch 16 | 32,000 | 31,884 | 387 | 2,983 | 5.3 | 390 | 496 | 428 | 498 | 950 | 53.7 | 77 | yes | yes |
| clob | ML-DSA-44 batch 64 | 6,000 | 5,984 | 343 | 5,204 | 6.4 | 347 | 860 | 797 | 234 | 420 | 10.5 | 66 | yes | yes |
| clob | ML-DSA-44 batch 64 | 9,000 | 8,986 | 341 | 4,181 | 6.0 | 345 | 692 | 631 | 284 | 529 | 15.4 | 44 | yes | yes |
| clob | ML-DSA-44 batch 64 | 12,000 | 11,978 | 339 | 3,660 | 5.7 | 347 | 606 | 546 | 322 | 566 | 20.1 | 44 | yes | yes |
| clob | ML-DSA-44 batch 64 | 15,000 | 14,953 | 341 | 3,361 | 5.6 | 346 | 557 | 497 | 319 | 589 | 23.9 | 51 | yes | yes |
| clob | ML-DSA-44 batch 64 | 18,000 | 17,960 | 340 | 3,133 | 5.5 | 350 | 520 | 460 | 332 | 659 | 29.1 | 51 | yes | yes |
| clob | ML-DSA-44 batch 64 | 21,000 | 20,921 | 339 | 2,994 | 5.4 | 345 | 497 | 437 | 373 | 743 | 34.2 | 54 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 2,000 | 1,996 | 726 | 13,764 | 7.0 | 737 | 2,277 | 2,137 | 238 | 469 | 9.7 | 13,985 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 4,000 | 3,993 | 726 | 9,085 | 6.0 | 733 | 1,506 | 1,374 | 265 | 521 | 18.1 | 13,960 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 6,000 | 5,989 | 726 | 7,575 | 5.7 | 737 | 1,256 | 1,128 | 318 | 592 | 26.7 | 13,949 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 8,000 | 7,985 | 726 | 6,806 | 5.5 | 732 | 1,130 | 1,002 | 321 | 640 | 35.7 | 13,961 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 10,000 | 9,979 | 726 | 6,353 | 5.4 | 740 | 1,055 | 928 | 356 | 754 | 44.5 | 13,964 | yes | yes |
| clob | SLH-DSA-128s batch 16 | 12,000 | 11,968 | 726 | 6,031 | 5.3 | 730 | 1,002 | 875 | 394 | 956 | 54.6 | 13,961 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 2,000 | 1,994 | 463 | 12,106 | 8.2 | 475 | 2,000 | 1,906 | 220 | 349 | 9.4 | 4,673 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 4,000 | 3,991 | 453 | 7,406 | 6.6 | 462 | 1,226 | 1,141 | 291 | 532 | 17.8 | 4,676 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 6,000 | 5,977 | 456 | 5,907 | 6.1 | 460 | 978 | 895 | 310 | 586 | 26.6 | 4,671 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 8,000 | 7,972 | 423 | 4,956 | 5.9 | 434 | 821 | 745 | 354 | 634 | 35.0 | 3,511 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 10,000 | 9,971 | 431 | 4,522 | 5.7 | 438 | 750 | 673 | 362 | 737 | 44.0 | 3,743 | yes | yes |
| clob | SLH-DSA-128s batch 64 | 12,000 | 11,948 | 433 | 4,225 | 5.5 | 436 | 701 | 624 | 396 | 781 | 51.9 | 3,901 | yes | yes |
| clob | secp256k1 (classical) | 8,000 | 7,976 | 146 | 2,262 | 5.2 | 151 | 372 | 348 | 231 | 375 | 14.5 | 82 | yes | yes |
| clob | secp256k1 (classical) | 12,000 | 11,975 | 146 | 1,812 | 5.2 | 150 | 299 | 274 | 274 | 519 | 21.6 | 82 | yes | yes |
| clob | secp256k1 (classical) | 16,000 | 15,941 | 146 | 1,596 | 5.2 | 151 | 263 | 239 | 335 | 613 | 29.7 | 82 | yes | yes |
| clob | secp256k1 (classical) | 20,000 | 19,901 | 147 | 1,464 | 5.1 | 150 | 242 | 217 | 353 | 664 | 36.2 | 82 | yes | yes |
| clob | secp256k1 (classical) | 24,000 | 23,941 | 147 | 1,370 | 5.1 | 151 | 227 | 201 | 359 | 721 | 43.7 | 82 | yes | yes |
| clob | secp256k1 (classical) | 28,000 | 27,871 | 147 | 1,306 | 5.1 | 150 | 216 | 191 | 429 | 821 | 49.2 | 82 | yes | yes |

### Classical ERC-20 p99 recheck

The 8-vCPU measurement for sei-protocol/seth#368 showed ERC-20 p99 finality
of 6.3 s with the fix against 1.8 s without at 4,000 tx/s. On Harbor it
does not reproduce. Classical secp256k1 on Seth `main`, N=6 and a follower,
two networks each of `bed211f` (before the merge) and
`e58aa7db08c870635854437fe2a298405c43ac10` (after, which includes
`b4679e0`). AppHash agreed and the follower kept up in all 16 networks.

| Workload | Offered tx/s | p50 ms before (run 1, 2) | p50 ms after | p99 ms before (run 1, 2) | p99 ms after |
|---|---:|---:|---:|---:|---:|
| noop | 4,000 | 213, 239 | 202, 216 | 415, 462 | 329, 449 |
| noop | 8,000 | 232, 258 | 212, 231 | 439, 488 | 341, 470 |
| noop | 12,000 | 243, 269 | 226, 244 | 454, 496 | 361, 490 |
| noop | 16,000 | 245, 267 | 285, 248 | 481, 503 | 503, 498 |
| erc20 | 4,000 | 202, 271 | 241, 214 | 334, 459 | 462, 450 |
| erc20 | 8,000 | 214, 286 | 305, 231 | 334, 481 | 482, 477 |
| erc20 | 12,000 | 228, 322 | 270, 244 | 353, 504 | 505, 502 |
| erc20 | 16,000 | 278, 267 | 291, 255 | 511, 506 | 514, 487 |

Run-to-run spread is as large as the before/after difference and goes both
ways, so the 8-vCPU figure was CPU starvation on that machine.

## Harbor: dissemination against committee size **[measured]**

No-op workload, N = 6, 12, 25 and 50 validators and a follower, 120 s per
step, fix commit `17cf65ea19b69b1bc395e9da01897dc0701fa1be` in every cell.
Four variants: ML-DSA-44 accounts with the SIP-5 ML-DSA committee (`sip5`),
the same accounts with an ed25519 committee, that again re-fetching held
blocks (baseline), and classical secp256k1 accounts with an ed25519
committee.

**All N validators share one 96-vCPU pod.** At N=6 and 12 that is not a
limit. At N=25 the top steps miss p99, and at N=50 every cell but the
100 tx/s ML-DSA step is overloaded: included rate under offered, p99 of
9 s to 33 s, and per-validator output spread by up to a factor of ten.
N=50 cells show what the
protocol tries to send, not a clean knee, and one host per validator is
needed to separate protocol cost from host CPU. **AppHash agreed and the
follower kept up in all 16 networks**, overloaded ones included.

Stream columns are totals over all validators. "Sealed ÷ payload" is sealed
frame bytes over the sum of stream payload bytes.

| N | Variant | Offered tx/s | Included tx/s | Wire B/tx | Proposal copies | Out B/tx per validator (mean; min–max) | In B/tx per validator | Lane-vote msgs/s | Lane-vote payload MB/s | All stream payload MB/s | Sealed MB/s | Sealed ÷ payload | p99 ms | AppHash agrees | Follower keeps up |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 6 | ML-DSA-44 | 1,000 | 998 | 33,871 | 6.1 | 5,603; 5,211–6,918 | 5,155 | 663 | 3.3 | 30.0 | 33.8 | 1.13 | 305 | yes | yes |
| 6 | ML-DSA-44 | 2,000 | 1,998 | 24,548 | 5.5 | 4,069; 3,833–4,723 | 3,635 | 662 | 3.3 | 44.9 | 49.0 | 1.09 | 341 | yes | yes |
| 6 | ML-DSA-44 | 4,000 | 3,990 | 19,924 | 5.3 | 3,309; 3,143–3,669 | 2,880 | 658 | 3.2 | 74.7 | 79.5 | 1.06 | 368 | yes | yes |
| 6 | ML-DSA-44 | 8,000 | 7,982 | 17,542 | 5.1 | 2,918; 2,728–3,111 | 2,493 | 654 | 3.2 | 134.1 | 140.1 | 1.04 | 423 | yes | yes |
| 12 | ML-DSA-44 | 1,000 | 997 | 128,455 | 15.9 | 10,669; 10,052–15,389 | 10,430 | 3,069 | 15.8 | 111.1 | 128.2 | 1.15 | 458 | yes | yes |
| 12 | ML-DSA-44 | 2,000 | 1,994 | 79,320 | 13.5 | 6,590; 6,225–8,710 | 6,365 | 2,953 | 15.2 | 140.8 | 158.2 | 1.12 | 504 | yes | yes |
| 12 | ML-DSA-44 | 4,000 | 3,984 | 54,895 | 12.2 | 4,564; 4,187–5,805 | 4,345 | 2,963 | 15.3 | 200.2 | 218.7 | 1.09 | 558 | yes | yes |
| 12 | ML-DSA-44 | 8,000 | 7,981 | 42,296 | 11.5 | 3,520; 3,302–4,146 | 3,306 | 2,976 | 15.3 | 317.2 | 337.7 | 1.06 | 1,994 | yes | yes |
| 25 | ML-DSA-44 | 250 | 250 | 2,225,162 | 60.6 | 88,954; 84,177–141,443 | 88,740 | 14,496 | 82.0 | 496.7 | 555.5 | 1.12 | 470 | yes | yes |
| 25 | ML-DSA-44 | 500 | 496 | 809,563 | 43.9 | 32,354; 30,821–47,421 | 32,214 | 12,873 | 72.9 | 356.3 | 402.1 | 1.13 | 1,482 | yes | yes |
| 25 | ML-DSA-44 | 1,000 | 993 | 419,316 | 33.9 | 16,757; 15,518–23,617 | 16,642 | 12,557 | 71.1 | 372.2 | 416.5 | 1.12 | 1,610 | yes | yes |
| 50 | ML-DSA-44 | 100 | 98 | 34,013,724 | 137.6 | 680,232; 652,002–1,069,436 | 679,849 | 49,360 | 325.2 | 3,130.9 | 3,345.0 | 1.07 | 1,369 | yes | yes |
| 50 | ML-DSA-44 | 200 | 195 | 5,359,891 | 103.5 | 107,180; 103,002–141,789 | 107,125 | 33,243 | 220.5 | 961.5 | 1,049.1 | 1.09 | 8,906 | yes | yes |
| 50 | ML-DSA-44 | 400 | 368 | 2,660,618 | 78.8 | 53,202; 51,112–64,996 | 53,129 | 31,575 | 209.5 | 900.0 | 979.6 | 1.09 | 14,588 | yes | yes |
| 6 | secp256k1 (classical) | 1,000 | 998 | 11,179 | 6.5 | 1,830; 1,800–1,894 | 1,820 | 3,594 | 0.8 | 2.3 | 11.2 | 4.81 | 296 | yes | yes |
| 6 | secp256k1 (classical) | 2,000 | 1,996 | 5,909 | 5.8 | 968; 949–1,003 | 954 | 3,578 | 0.8 | 3.0 | 11.8 | 3.97 | 302 | yes | yes |
| 6 | secp256k1 (classical) | 4,000 | 3,995 | 3,315 | 5.5 | 544; 535–561 | 527 | 3,582 | 0.8 | 4.3 | 13.2 | 3.08 | 317 | yes | yes |
| 6 | secp256k1 (classical) | 8,000 | 7,987 | 2,002 | 5.2 | 329; 319–337 | 311 | 3,570 | 0.8 | 6.9 | 16.0 | 2.30 | 332 | yes | yes |
| 12 | secp256k1 (classical) | 1,000 | 998 | 74,447 | 17.2 | 6,173; 6,080–6,496 | 6,172 | 30,978 | 6.9 | 13.5 | 74.3 | 5.52 | 293 | yes | yes |
| 12 | secp256k1 (classical) | 2,000 | 1,996 | 38,980 | 14.3 | 3,233; 3,194–3,400 | 3,227 | 31,591 | 7.1 | 15.0 | 77.8 | 5.20 | 299 | yes | yes |
| 12 | secp256k1 (classical) | 4,000 | 3,994 | 20,121 | 12.7 | 1,669; 1,643–1,754 | 1,661 | 31,440 | 7.0 | 17.5 | 80.4 | 4.58 | 311 | yes | yes |
| 12 | secp256k1 (classical) | 8,000 | 7,981 | 11,017 | 11.9 | 914; 900–948 | 905 | 31,415 | 7.0 | 22.8 | 88.0 | 3.85 | 499 | yes | yes |
| 25 | secp256k1 (classical) | 500 | 499 | 888,561 | 59.4 | 35,502; 35,245–38,045 | 35,502 | 189,412 | 42.4 | 81.6 | 443.4 | 5.43 | 458 | yes | yes |
| 25 | secp256k1 (classical) | 1,000 | 993 | 437,373 | 44.5 | 17,474; 17,336–18,516 | 17,472 | 216,757 | 48.6 | 76.3 | 434.7 | 5.70 | 1,128 | yes | yes |
| 25 | secp256k1 (classical) | 2,000 | 1,964 | 205,271 | 33.0 | 8,200; 3,309–9,223 | 8,197 | 203,591 | 45.6 | 73.6 | 403.4 | 5.48 | 5,387 | yes | yes |
| 50 | secp256k1 (classical) | 250 | 243 | 3,247,600 | 118.1 | 64,928; 7,193–86,719 | 64,882 | 353,228 | 79.0 | 191.1 | 790.5 | 4.14 | 9,053 | yes | yes |
| 50 | secp256k1 (classical) | 500 | 475 | 1,318,996 | 84.3 | 26,365; 2,086–39,812 | 26,339 | 374,602 | 83.9 | 144.4 | 631.5 | 4.37 | 16,706 | yes | yes |
| 50 | secp256k1 (classical) | 1,000 | 919 | 685,546 | 63.0 | 13,703; 1,565–21,444 | 13,690 | 398,970 | 89.4 | 157.2 | 641.1 | 4.08 | 15,206 | yes | yes |
| 6 | ML-DSA-44 accounts, ed25519 committee | 1,000 | 998 | 25,825 | 5.0 | 4,263; 4,145–4,387 | 3,854 | 3,568 | 0.8 | 16.5 | 25.8 | 1.56 | 319 | yes | yes |
| 6 | ML-DSA-44 accounts, ed25519 committee | 2,000 | 1,998 | 20,638 | 5.0 | 3,417; 3,328–3,468 | 3,000 | 3,597 | 0.8 | 31.6 | 41.2 | 1.31 | 445 | yes | yes |
| 6 | ML-DSA-44 accounts, ed25519 committee | 4,000 | 3,990 | 17,892 | 5.0 | 2,971; 2,874–3,109 | 2,552 | 3,577 | 0.8 | 61.1 | 71.4 | 1.17 | 479 | yes | yes |
| 6 | ML-DSA-44 accounts, ed25519 committee | 8,000 | 7,976 | 16,626 | 5.0 | 2,765; 2,617–2,832 | 2,343 | 3,590 | 0.8 | 121.1 | 132.6 | 1.10 | 536 | yes | yes |
| 12 | ML-DSA-44 accounts, ed25519 committee | 1,000 | 998 | 105,204 | 11.2 | 8,732; 8,562–9,285 | 8,527 | 30,988 | 6.9 | 42.0 | 105.0 | 2.50 | 333 | yes | yes |
| 12 | ML-DSA-44 accounts, ed25519 committee | 2,000 | 1,993 | 67,786 | 11.1 | 5,630; 5,415–5,903 | 5,423 | 31,305 | 7.0 | 71.7 | 135.1 | 1.89 | 479 | yes | yes |
| 12 | ML-DSA-44 accounts, ed25519 committee | 4,000 | 3,994 | 48,976 | 11.1 | 4,071; 3,840–4,338 | 3,861 | 30,939 | 6.9 | 131.6 | 195.7 | 1.49 | 531 | yes | yes |
| 12 | ML-DSA-44 accounts, ed25519 committee | 8,000 | 7,983 | 38,697 | 11.0 | 3,220; 3,006–3,328 | 3,010 | 27,228 | 6.1 | 252.0 | 309.0 | 1.23 | 2,140 | yes | yes |
| 25 | ML-DSA-44 accounts, ed25519 committee | 500 | 496 | 626,624 | 25.0 | 25,037; 24,629–28,055 | 24,936 | 138,086 | 30.9 | 84.5 | 310.7 | 3.68 | 1,327 | yes | yes |
| 25 | ML-DSA-44 accounts, ed25519 committee | 1,000 | 989 | 326,506 | 24.4 | 13,046; 12,671–14,736 | 12,947 | 134,585 | 30.1 | 112.5 | 323.2 | 2.87 | 1,657 | yes | yes |
| 25 | ML-DSA-44 accounts, ed25519 committee | 2,000 | 1,984 | 188,183 | 24.2 | 7,520; 7,168–8,430 | 7,419 | 134,928 | 30.2 | 173.2 | 373.7 | 2.16 | 2,685 | yes | yes |
| 50 | ML-DSA-44 accounts, ed25519 committee | 250 | 153 | 3,653,175 | 52.4 | 73,044; 32,886–83,893 | 72,970 | 198,841 | 44.5 | 238.1 | 560.0 | 2.35 | 23,899 | yes | yes |
| 50 | ML-DSA-44 accounts, ed25519 committee | 500 | 441 | 1,217,400 | 57.2 | 24,340; 23,775–26,695 | 24,276 | 345,937 | 77.5 | 180.5 | 536.9 | 2.97 | 33,235 | yes | yes |
| 50 | ML-DSA-44 accounts, ed25519 committee | 1,000 | 856 | 873,398 | 49.5 | 17,462; 16,784–19,447 | 17,408 | 507,294 | 113.6 | 271.8 | 748.2 | 2.75 | 19,312 | yes | yes |
| 6 | same, re-fetching (baseline) | 1,000 | 998 | 42,841 | 5.0 | 7,102; 6,967–7,416 | 6,695 | 3,571 | 0.8 | 31.4 | 42.8 | 1.36 | 442 | yes | yes |
| 6 | same, re-fetching (baseline) | 2,000 | 1,995 | 36,785 | 5.0 | 6,108; 6,004–6,248 | 5,694 | 3,569 | 0.8 | 61.1 | 73.4 | 1.20 | 449 | yes | yes |
| 6 | same, re-fetching (baseline) | 4,000 | 3,990 | 33,781 | 5.0 | 5,618; 5,404–5,791 | 5,199 | 3,576 | 0.8 | 120.7 | 134.8 | 1.12 | 480 | yes | yes |
| 6 | same, re-fetching (baseline) | 8,000 | 7,977 | 32,071 | 5.0 | 5,339; 5,113–5,691 | 4,919 | 3,570 | 0.8 | 239.4 | 255.9 | 1.07 | 524 | yes | yes |
| 12 | same, re-fetching (baseline) | 1,000 | 998 | 143,064 | 11.2 | 11,885; 11,344–12,542 | 11,684 | 30,902 | 6.9 | 71.9 | 142.9 | 1.99 | 444 | yes | yes |
| 12 | same, re-fetching (baseline) | 2,000 | 1,996 | 102,793 | 11.1 | 8,546; 7,915–9,098 | 8,341 | 31,389 | 7.0 | 131.7 | 205.3 | 1.56 | 483 | yes | yes |
| 12 | same, re-fetching (baseline) | 4,000 | 3,991 | 81,278 | 11.0 | 6,763; 6,049–7,315 | 6,556 | 30,854 | 6.9 | 250.1 | 324.5 | 1.30 | 557 | yes | yes |
| 12 | same, re-fetching (baseline) | 8,000 | 7,970 | 69,921 | 11.0 | 5,822; 5,287–6,514 | 5,612 | 27,683 | 6.2 | 487.5 | 557.4 | 1.14 | 2,182 | yes | yes |
| 25 | same, re-fetching (baseline) | 500 | 496 | 717,520 | 25.0 | 28,672; 25,685–45,367 | 28,572 | 137,310 | 30.7 | 116.0 | 356.2 | 3.07 | 1,370 | yes | yes |
| 25 | same, re-fetching (baseline) | 1,000 | 991 | 401,846 | 24.3 | 16,059; 13,399–30,786 | 15,961 | 132,809 | 29.7 | 174.1 | 398.4 | 2.29 | 1,654 | yes | yes |
| 25 | same, re-fetching (baseline) | 2,000 | 1,958 | 262,940 | 24.1 | 10,510; 7,890–25,220 | 10,407 | 134,815 | 30.2 | 295.9 | 515.1 | 1.74 | 3,086 | yes | yes |
| 50 | same, re-fetching (baseline) | 250 | 245 | 2,213,713 | 43.7 | 44,255; 5,865–113,881 | 44,163 | 269,842 | 60.3 | 168.7 | 544.0 | 3.22 | 17,042 | yes | yes |
| 50 | same, re-fetching (baseline) | 500 | 439 | 1,991,715 | 49.1 | 39,824; 5,497–103,264 | 39,828 | 425,427 | 95.3 | 374.9 | 881.1 | 2.35 | 18,949 | yes | yes |
| 50 | same, re-fetching (baseline) | 1,000 | 875 | 955,585 | 53.5 | 19,106; 3,810–76,967 | 19,059 | 458,109 | 102.6 | 368.6 | 838.0 | 2.27 | 18,651 | yes | yes |

What grows with N:

- **Transaction copies are at the floor.** Every validator must hold every
  transaction, so N−1 copies is the minimum. With an ed25519 committee the
  proposal stream carries 5.0, 11.0 and 24.2 copies at N = 6, 12 and 25.
  Erasure coding or sending straight to the lane owner cannot reduce that
  total, so neither was prototyped; the headroom is in what follows.
- **Bytes per transaction per validator do not fall as N grows, they
  rise**, because everything other than transactions is per tick and grows
  faster than N. ML-DSA accounts at 1,000 tx/s, outbound per validator per
  transaction: 5,603 B at N=6, 10,669 at N=12, 16,757 at N=25. Inbound is
  below outbound by what goes to the follower, under 15% at N=6 and under
  1% at N=25.
- **Total wire bytes per transaction** at 1,000 tx/s, ML-DSA committee:
  33.9 kB, 128 kB, 419 kB at N = 6, 12, 25: 13.6, 51.6 and 168 times the
  transaction. Classical at 1,000 tx/s: 11.2 kB, 74.4 kB, 437 kB.

### Lane votes: N²(N−1) messages a tick

With an ed25519 committee every validator signs one 224 B vote for each lane
block and sends it to each of its N−1 peers. With N lanes each producing a
block every 50 ms tick, that is N lanes × N voters × (N−1) peers = N²(N−1)
vote messages a tick across the network, 20 ticks a second, whatever the
transaction rate. The count is of messages over all validators; each
validator sends N(N−1) and receives N(N−1) a tick. This is read from
`take_lane_vote` and `vote` in `seth-validator` **[inferred]** and matches
the counters **[measured]**:

| N | 20·N²(N−1) msgs/s | Measured msgs/s (classical) | Measured ÷ predicted | Vote payload MB/s, network | Vote payload MB/s, per validator | Share of all stream payload |
|---:|---:|---:|---:|---:|---:|---:|
| 6 | 3,600 | 3,570 to 3,594 | 0.99 to 1.00 | 0.8 | 0.13 | 12% to 35% |
| 12 | 31,680 | 30,978 to 31,591 | 0.98 to 1.00 | 6.9 to 7.1 | 0.58 | 31% to 51% |
| 25 | 300,000 | 189,412 to 216,757 | 0.63 to 0.72 | 42.4 to 48.6 | 1.7 to 1.9 | 52% to 64% |
| 50 | 2,450,000 | 353,228 to 398,970 | 0.14 to 0.16 | 79.0 to 89.4 | 1.6 to 1.8 | 41% to 58% |

At N=6 and 12 the measurement is the formula to within 2%. At N=25 the
network delivers two thirds of it and at N=50 a seventh: lanes can no
longer produce a block every tick on this host, so the cubic term is what
throttles the committee rather than what it achieves. At full tick rate
N=50 would need 549 MB/s of vote payload, 11 MB/s per validator, before
any transaction.

The SIP-5 ML-DSA committee already avoids the cube: it sends one tip vote a
tick covering all lanes, N(N−1) messages a tick. Measured 654 to 663,
2,953 to 3,069, 12,557 to 14,496 and 31,575 to 49,360 msgs/s at N = 6, 12,
25, 50 against 600, 2,640, 12,000 and 49,000 predicted. Each tip vote is
4.9 kB at N=6 and 6.6 kB at N=50 (an ML-DSA signature plus the tips), so
the bytes are 3.3, 15.3, 71 to 82 and 210 to 325 MB/s across the network.
Its app QC stream is larger again: 129 to 249 MB/s at N=25 and 197 to
2,035 MB/s at N=50.

### The 1,044 B frame

`seth-p2p`'s SecretConnection, like Tendermint's, seals fixed frames: a 4 B
length, 1,024 B of data and a 16 B tag, 1,044 B on the wire whatever the
data length (`secret.rs`: `SEALED = 4 + 1024 + 16`). `flush` seals a partly
filled frame as a whole one. A 224 B lane vote flushed on its own therefore
costs 1,044 B, 4.7 times its size, and a full frame costs 2% **[inferred
from the code]**.

Measured, sealed bytes over stream payload bytes: 1.04 to 1.15 for ML-DSA
accounts and committee, where 2.5 kB transactions and 5 kB votes fill
frames; **2.3 to 4.8 for classical at N=6 and 3.9 to 5.7 at N=12 to 50**,
where most messages are 224 B votes. At N=25 classical the validators seal
386,000 to 425,000 frames a second (403 to 443 MB/s) to carry 74 to
82 MB/s of payload. The classical 11.2 kB per transaction at N=6 and
1,000 tx/s is 2.3 kB of stream payload and 8.9 kB of padding.

Two changes follow, neither made here: coalesce small messages into a frame
before flushing (a tick's worth of votes for one peer fits in a few
frames), and send one vote a tick covering all lanes as the ML-DSA
committee does. Together they remove most of the non-transaction bytes at
N ≥ 12 for classical and PQ alike. Dropping the padding to variable-length
frames would also do it but reveals message lengths to an observer, which
fixed frames exist to hide.

## Earlier run: 8 vCPU, N=6 and a follower, 120 s per step

**Superseded by the Harbor rerun above for rates and latency.** Kept
because it is the only run with packet-level wire bytes (`iptables`
counters, TCP/IP headers included) and with FN-DSA re-fetching. In this
section "+ own blocks" is the first version of the held-block change,
switched on by `SETH_LOCAL_BLOCKS`; that flag no longer exists, and the
behaviour is now the default for committee members.

One machine (8 vCPU Xeon, 31 GB), six validators, one follower and the load
generator together, as in Team A's race. `scripts/pq-race.sh` with
`VARIANTS="sip5 sip5-local sip5-fn sip5-fn-local" RATES="2000 4000"
STEP_SECS=120`. AppHash agreed across all validators and the follower in all
twelve networks **[measured]**. Raw results are in `pq-bytes/race.json`.

| Workload | Variant | Offered tx/s | Included tx/s | Tx B | Wire B/tx | Proposals B/tx | GET_BLOCK B/tx | Out MB/s per validator | Finality p50 ms | Validator cores | Follower keeps up |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| noop | ML-DSA-44 (baseline) | 2,000 | 1,838 | 2,491 | 42,020 | 14,652 | 17,318 | 12.9 | 4,868 | 6.6 | yes |
| noop | ML-DSA-44 (baseline) | 4,000 | 1,568 | 2,491 | 71,242 | 31,751 | 32,205 | 18.6 | 41,315 | 6.9 | yes |
| noop | ML-DSA-44 + own blocks | 2,000 | 1,988 | 2,491 | 25,796 | 13,868 | 2,502 | 8.5 | 503 | 6.0 | yes |
| noop | ML-DSA-44 + own blocks | 4,000 | 2,122 | 2,491 | 32,276 | 23,465 | 3,933 | 11.4 | 27,111 | 6.9 | yes |
| noop | FN-DSA-512 | 2,000 | 1,997 | 737 | 20,193 | 5,117 | 5,217 | 6.7 | 258 | 3.5 | yes |
| noop | FN-DSA-512 | 4,000 | 3,992 | 737 | 14,820 | 4,366 | 5,178 | 9.9 | 382 | 5.3 | yes |
| noop | FN-DSA-512 + own blocks | 2,000 | 1,995 | 737 | 14,579 | 5,142 | 750 | 4.8 | 233 | 3.3 | yes |
| noop | FN-DSA-512 + own blocks | 4,000 | 3,983 | 737 | 9,725 | 4,417 | 743 | 6.5 | 334 | 4.8 | yes |
| erc20 | ML-DSA-44 (baseline) | 2,000 | 1,734 | 2,560 | 45,372 | 15,756 | 19,127 | 13.1 | 9,465 | 6.7 | no |
| erc20 | ML-DSA-44 (baseline) | 4,000 | 1,608 | 2,560 | 65,637 | 31,836 | 27,217 | 17.6 | 45,435 | 6.9 | yes |
| erc20 | ML-DSA-44 + own blocks | 2,000 | 1,993 | 2,560 | 26,064 | 14,097 | 2,561 | 8.7 | 1,726 | 6.5 | yes |
| erc20 | ML-DSA-44 + own blocks | 4,000 | 1,960 | 2,560 | 35,721 | 26,016 | 4,561 | 11.7 | 41,707 | 6.9 | yes |
| erc20 | FN-DSA-512 | 2,000 | 1,995 | 806 | 21,230 | 5,484 | 5,710 | 7.1 | 294 | 3.6 | yes |
| erc20 | FN-DSA-512 | 4,000 | 3,875 | 806 | 16,048 | 4,861 | 5,786 | 10.4 | 452 | 5.6 | yes |
| erc20 | FN-DSA-512 + own blocks | 2,000 | 1,997 | 806 | 15,032 | 5,462 | 816 | 5.0 | 303 | 3.9 | yes |
| erc20 | FN-DSA-512 + own blocks | 4,000 | 3,991 | 806 | 10,137 | 4,760 | 813 | 6.7 | 375 | 5.3 | yes |
| clob | ML-DSA-44 (baseline) | 2,000 | 1,747 | 2,527 | 43,441 | 15,406 | 17,911 | 12.6 | 10,864 | 6.8 | no |
| clob | ML-DSA-44 (baseline) | 4,000 | 1,197 | 2,527 | 89,753 | 37,850 | 42,558 | 17.9 | 47,731 | 6.9 | yes |
| clob | ML-DSA-44 + own blocks | 2,000 | 1,770 | 2,527 | 26,584 | 15,309 | 2,692 | 7.8 | 12,423 | 6.8 | yes |
| clob | ML-DSA-44 + own blocks | 4,000 | 1,592 | 2,527 | 41,498 | 31,707 | 4,445 | 11.0 | 35,705 | 6.8 | yes |
| clob | FN-DSA-512 | 2,000 | 1,996 | 773 | 20,702 | 5,280 | 5,451 | 6.9 | 390 | 5.3 | yes |
| clob | FN-DSA-512 | 4,000 | 3,027 | 773 | 15,998 | 5,524 | 5,736 | 8.1 | 21,170 | 6.7 | yes |
| clob | FN-DSA-512 + own blocks | 2,000 | 1,992 | 773 | 14,842 | 5,325 | 785 | 4.9 | 318 | 5.0 | yes |
| clob | FN-DSA-512 + own blocks | 4,000 | 3,026 | 773 | 10,567 | 5,587 | 823 | 5.3 | 20,270 | 6.7 | no |

Reading it:

- **Where the baseline bytes go** (noop, 2,000 tx/s): proposals 14,652 B/tx,
  which is 5.9 copies of the transaction, one to each of five peers;
  `GET_BLOCK` 17,318 B/tx, 7.0 copies; votes and QCs 5,191 B/tx; the
  remaining ~4.9 kB is outside the per-stream payload counters (framing and transport; not broken down).
- **The seven `GET_BLOCK` copies are the redundancy.** Each validator runs
  the follower pipeline to execute, and that pipeline asks a peer for every
  lane block of every finalized road even though the validator's own
  consensus state already holds it. Six validators plus the follower make
  seven. With `SETH_LOCAL_BLOCKS` the validator reads the block it holds and
  `GET_BLOCK` falls to 2,502 B/tx: the one copy the follower needs.
- **Proposals are already at the floor.** Every validator must hold every
  transaction, so N−1 = 5 copies is the minimum for full replication; 5.9
  measured. Erasure coding moves upload from the proposer to its peers but
  cannot go below 5 copies in total, so it gains nothing at N=6
  **[modelled]**. It is worth revisiting only for large committees where the
  proposer's uplink, not the total, is the limit.
- **This machine is CPU-bound for ML-DSA.** The ML-DSA variants use 6.6 to
  6.9 of 8 cores and miss 2,000 tx/s on ERC-20 and CLOB, so their included
  rates here understate ML-DSA on Team A's hardware and mix CPU with bytes.
  Bytes per transaction are the comparable figures. At 4,000 tx/s offered
  the ML-DSA rows are overloaded and their bytes per transaction are
  inflated by work on transactions that were never included.
- FN-DSA-512 is the only variant that holds 4,000 tx/s (noop, ERC-20) with
  finality under half a second. CLOB tops out near 3,000 tx/s for both FN
  variants on execution CPU, not bytes.
- One step in each of three networks reports the follower not keeping up at
  the sample taken; AppHash still agreed at the checked height.

## 1. Generic compression **[measured]**

`seth-pqbytes compress` over 30,000 presigned ML-DSA-44 transactions per
workload; compressed size as a fraction of the original (1.000 = no gain).
Dictionaries were trained with zstd's builder on a disjoint half of the
corpus.

| Input | Bytes | lz4 | zstd-3 | zstd-19 | zstd-3 + 16 kB dict | zstd-19 + 112 kB dict |
|---|---:|---:|---:|---:|---:|---:|
| One signature | 2,420 | 1.000 | 1.000 | 0.999 | 1.000 | 1.000 |
| One noop tx | 2,491 | 0.997 | 1.000 | 0.994 | 0.988 | 0.985 |
| One ERC-20 tx | 2,560 | 0.989 | 0.993 | 0.986 | 0.967 | 0.967 |
| One CLOB tx | 2,527 | 0.991 | 0.999 | 0.990 | 0.971 | 0.971 |
| 2 MB lane block of signatures | 1.86 MB | 1.000 | 1.000 | 0.995 | – | – |
| 2 MB lane block, noop | 1.92 MB | 0.987 | 0.980 | 0.978 | – | – |
| 2 MB lane block, ERC-20 | 1.97 MB | 0.963 | 0.954 | 0.952 | – | – |
| 2 MB lane block, CLOB | 1.94 MB | 0.970 | 0.964 | 0.961 | – | – |
| Same block, bodies only, ERC-20 | 108 kB | 0.246 | 0.157 | 0.155 | – | – |
| One SLH-DSA-128s signature | 7,856 | 1.000 | 1.000 | 1.000 | 0.996 | 0.977 |
| 1,024 SLH-DSA signatures of one key | 4.02 MB | 1.000 | 0.984 | 0.959 | – | – |

Signatures are incompressible, as expected. The only compressible bytes are
the 71 to 140 B transaction body, which compresses 4× to 6× inside a block
but is 3% to 5% of an ML-DSA transaction. Block compression becomes worth
having only after signatures shrink: for FN-DSA-512 ERC-20 the body is 17%
of the transaction, so zstd-3 on the block would save about 15%
**[modelled]**. zstd-3 runs at 86 to 209 MB/s per core on these blocks.
The 2.3% dictionary gain on one SLH-DSA signature comes from 577 repeats of
the top hypertree layer among 1,024 signatures of one key; it is per-key,
needs a per-key dictionary, and is not worth a protocol feature.

## 2. Entropy coding of signature internals **[measured]**

`seth-pqbytes mldsa` over 180,000 race signatures and 2,000 fresh ones.

- `z` is 4 polynomials of 256 coefficients packed at 18 bits. Its measured
  entropy is 17.998 of 18 bits (estimator bias 0.001 bit). FIPS 204 already
  packs `z` at its entropy: rejection sampling makes it uniform on its
  range. rANS or Huffman on `z` gains nothing.
- The hint is ω+k = 84 bytes holding 62.7 positions on average. A Rice code
  over the sorted positions brings the signature to 2,381 B mean (2,365 to
  2,390), **1.6%** smaller.
- Round trip is exact for all 180,000, and all 2,000 fresh signatures verify
  with the unmodified `fips204` verifier after decoding. Encode 19 µs,
  decode 22 µs.
- The published compressed-Dilithium results apply to Dilithium's larger
  parameter sets and to changing the scheme (for example a Gaussian `z`),
  not to recoding a FIPS 204 ML-DSA-44 signature.
- SLH-DSA is hash output throughout; nothing to code, confirmed above.

Verdict: not worth a wire format. If it were adopted, the transaction hash
must be over the decoded 2,420 B form and the decoder must reject
non-canonical encodings, or the same transaction has several wire forms.

## 3. Public keys and other per-transaction overhead **[confirmed]**

Team A's `PqAuthTx` carries the sender address and a one-byte algorithm id;
the 1,312 B ML-DSA-44 public key lives in the binding registry and is read
at verification. A noop transaction is 2,491 B: 2,420 B signature and 71 B
of everything else (fees, nonce, destination, 20 B sender, algorithm id,
RLP framing). There is nothing left to remove outside the signature: it is
97.1% of the transaction.

## 4. Same-sender Merkle batching **[measured in bench and raced]**

`seth-pqbytes batch`: SHA-256 Merkle tree over N transaction bodies of one
sender, one ML-DSA-44 signature over the root.

| N | Batch carried together, B/tx | Each tx carries its path, signature once per block, B/tx | Each tx carries path and signature, B/tx | Verify µs/tx (together) |
|---:|---:|---:|---:|---:|
| 1 | 2,491 | 2,523 | 2,491 | 89 |
| 4 | 676 | 748 | 2,555 | 23 |
| 16 | 222 | 352 | 2,619 | 6.8 |
| 64 | 109 | 301 | 2,683 | 2.6 |
| 256 | 80 | 337 | 2,747 | 1.6 |
| 1,024 | 73 | 393 | 2,811 | 1.3 |

- The win exists only when the batch's transactions share a lane block, so
  the signature is carried once. Carried together the cost is body +
  2,420/N; with per-transaction paths it bottoms out near N=64 because the
  32 B per level outgrows the amortized signature. Independent transactions
  that each carry the signature are worse than no batching.
- Signing is one ML-DSA signature per batch (391 µs) plus hashing.
- Latency: the sender holds transactions until N are ready. A sender at
  100 tx/s waits 160 ms for N=16 **[modelled]**; a sender at 1 tx/s gains
  nothing. This is for market makers, sequencers and exchanges.
- **SIP-5 amendment required.** The bound PQ key still authorizes and
  anyone can still verify later (root signature plus path), but the signed
  object changes. The amendment must define: a batch transaction form whose
  signature covers `H(context ‖ chain id ‖ sender ‖ first nonce ‖ N ‖
  root)`; leaves as the per-transaction signing hashes in nonce order;
  whether a batch is all-or-nothing in a block (recommended, it removes
  paths and partial-replay cases); gas charged for one verification plus
  per-leaf hashing; and that receipts and transaction hashes stay
  per-transaction.

**In the race.** `seth-pqload` signs N consecutive nonces of one sender
with one ML-DSA-44 or SLH-DSA-128s signature over the Merkle root; the
first transaction carries the signature and every transaction carries its
path. Results are in the Harbor section. The node side is a measurement
prototype only: a validator remembers a signed root in memory when it sees
the batch's first transaction and authorizes the rest against it. That
state is not in consensus, so validators that saw different things can
disagree, which is the likely cause of the flagged AppHash disagreement.
A real design must make each transaction, or the whole batch as one unit,
verifiable from the block alone.

A hash chain instead of a tree gives the same bytes when carried together
and forces whole-batch verification; the tree is strictly more flexible.

## 5. Smaller schemes

| Scheme | Public key B | Signature B | Sign | Verify | Status |
|---|---:|---:|---:|---:|---|
| ML-DSA-44 (`fips204` 0.4.6) | 1,312 | 2,420 | 485 µs | 100 µs | measured |
| FN-DSA-512 (`fn-dsa` 0.4.0) | 897 | 666 | 279 µs | 18 µs | measured |
| SLH-DSA-SHA2-128s (`slh-dsa` 0.2.0) | 32 | 7,856 | 758 ms | 758 µs | measured |
| SLH-DSA-SHA2-128-24 (SP 800-230 ipd, April 2026) | 32 | 3,856 | slower than 128s per the draft | faster per the draft | from the draft; no implementation found |
| LMS SHA256 M32 H5/W8, 32 signatures | 56 | 1,292 | 1.30 ms | 1.34 ms | measured |
| LMS SHA256 M32 H10/W8, 1,024 signatures | 56 | 1,452 | 1.25 ms | 1.30 ms | measured |
| LMS SHA256 M32 H10/W4, 1,024 signatures | 56 | 2,508 | 178 µs | 160 µs | measured |

**FN-DSA-512.** 3.6× smaller signatures, 5.6× cheaper verification, and it
is the variant that changed the race. Risks:

- FIPS 206 was not final when this was written; `fn-dsa` 0.4.0 follows a
  draft and its encoding may change. Check the current status before acting.
- Signing samples from a discrete Gaussian using floating-point arithmetic.
  A signer whose floats are not constant-time or not IEEE-exact can leak
  the key. Verification is integer-only, so validators are unaffected; the
  risk sits in wallets, HSMs and hardware signers, which is where it is
  hardest to control.
- Signatures are padded to 666 B; the mean padding measured is 10.9 B, so a
  variable-length form would save a further 1.6%.
- `fn-dsa` is unaudited. The harness uses algorithm id `0x03` and a
  placeholder gas price of 10,000; neither is allocated by SIP-5.
- SIP-5 change: register the algorithm id, lengths and gas. Semantics are
  unchanged.

**SLH-DSA-SHA2-128-24.** Halves SLH-DSA (3,856 B) by capping a key at 2^24
signatures. The draft states the sets are for firmware, software and
certificate signing and must not be used where the cap cannot be
guaranteed. An account key signs transactions and off-chain messages across
several devices; the chain can cap nonces but cannot see the other
signatures. It is still 5.8× FN-DSA-512 and 1.6× ML-DSA-44. Not
recommended for accounts. **[modelled; `slh-dsa` 0.2.0 has no such
parameter set]**

**LMS / XMSS.** LMS H10/W8 is 1,452 B, between FN-DSA and ML-DSA, but
verification is 13× ML-DSA's and a key holds 1,024 signatures (H=10); a
usable account needs HSS with larger signatures. One reused index, from a
restored backup or two devices, lets anyone forge. Stateful keys do not fit
user accounts. `lms-signature` is a release candidate and unaudited. XMSS
was not measured: same structure, same objection. **[measured for LMS]**

## 6. Block-level aggregation

- **STARK proof of N signature verifications [measured proxy].** No
  off-the-shelf prover for ML-DSA or SLH-DSA verification exists that could
  be run here. As the nearest runnable case, Winterfell 0.13.1's
  `lamport-a` example aggregates Lamport one-time signatures over a
  STARK-friendly hash, on the race machine:

  | Signatures | Proof | Prove | Verify |
  |---:|---:|---:|---:|
  | 4 | 48.8 kB | 0.57 s | 3.2 ms |
  | 16 | 58.5 kB | 1.48 s | 5.8 ms |
  | 64 | 72.0 kB | 4.86 s | 2.5 ms |
  | 256 | 86.2 kB | 8.61 s | 1.5 ms |

  At 256 signatures the proof is 337 B per signature, against 2,420. But
  proving takes 34 ms per signature for a scheme built to be cheap in a
  STARK; ML-DSA (SHAKE, NTTs mod 8,380,417) or SLH-DSA (thousands of
  SHA-256 calls) would cost orders of magnitude more **[inferred]**. It
  cannot fit a 50 ms lane tick: 11 times over for four signatures, 170
  times for 256. It could only run out of band, for archives.
- **Hash-based aggregation as in Ethereum's lean-signature work** relies on
  signers using a STARK-friendly hash-based scheme chosen for the prover.
  That is a new account scheme with stateful keys, not an aggregation of
  SIP-5 signatures. **[inferred]**
- **LaBRADOR-style lattice aggregation [blocked].** ePrint 2024/311 reports
  aggregate proofs of tens of kB for thousands of Falcon signatures with
  proving times in seconds. No maintained implementation was found to run,
  and it targets Falcon, not ML-DSA.
- SIP-5 impact of any of these: the per-transaction signature is replaced
  by a block proof, so "anyone can verify later" becomes "anyone can verify
  the proof", and soundness of the proof system joins the trust base. This
  is a different SIP.

## 7. Signature segregation **[modelled]**

Validators must see each signature once to verify it, so segregation cannot
reduce the proposal stream. What it can remove:

- The follower stream: 2,502 → about 71 B/tx if followers take bodies only.
- Storage on non-archive nodes: 2,491 → 71 B/tx. At 2,000 tx/s that is
  418 GB/day of signatures not kept.
- State sync and catch-up traffic, in the same ratio.

It requires the lane block to commit to bodies and signatures separately (a
witness root), so a pruned node can still prove what was signed and an
archive's signatures can be checked against the block. Today the block hash
covers whole transactions **[inferred from the code]**, so this is a block
format change, not only a SIP-5 one.

Trust change, stated exactly: a node that does not download signatures
accepts authorization on the word of the 2f+1 validators that signed the
block. That is the assumption it already makes for ordering and finality,
but today a follower independently detects a quorum that includes an
unauthorized transaction, and with segregation it does not. "Anyone can
verify later" then holds only while some archive still serves the
signatures. SIP-5 would need: the witness commitment, a minimum retention
period during which all validators must serve signatures, and a statement
that verification after that period depends on archives.

Not implemented: it changes the block format and its value is in storage
and sync, which the race does not measure.

## 8. Dissemination redundancy **[measured]**

Three sources of redundancy were measured; the numbers are in the two
Harbor sections.

- **Validators fetching blocks they hold**: seven copies of every
  transaction over `GET_BLOCK` at N=6. Fixed in sei-protocol/seth#368: a
  committee member's follower takes the lane block from the validator's
  own state, checks it against the header hash in the finalized road with
  the same `verify_block` call as a fetched block, and asks a peer if it
  is not held after five looks 20 ms apart (after the first look when it
  is catching up). No trust changes.
- **Proposals**: N−1 copies, the minimum for full replication, at every
  committee size measured. Erasure coding and direct-to-lane-owner
  submission were not prototyped because there is nothing above the floor
  for them to remove; erasure coding would only move upload from the
  proposer to its peers.
- **Per-tick committee traffic**: lane votes at N²(N−1) messages a tick and
  the 1,044 B frame each small message is padded to. This is the
  redundancy that grows with committee size and the next thing to cut.

## Security findings and Immunefi scope

Scope is decided against
https://github.com/sei-protocol/immunefi/tree/main/program. Its
Blockchain/DLT assets are `sei-chain` and `go-ethereum`; `seth` is not
listed. **Every finding below is therefore NOT WITHIN the policy as it
stands, the deciding exclusion being that the affected code is not an
in-scope asset.** The second column says which impact row would decide it
if the technique shipped in an in-scope asset.

| Finding | If shipped in an in-scope asset |
|---|---|
| FN-DSA signer leaks its key through floating-point timing or rounding | NOT WITHIN: the flaw is in the user's signer, not a listed asset. A key-recovery flaw in node-side code would be WITHIN, "Direct loss of funds" (Critical) |
| FN-DSA verifiers disagree on an edge-case encoding after the draft changes | WITHIN, "Unintended permanent chain split requiring hard fork" (High) |
| LMS/XMSS state index reused, or SLH-DSA-128-24 key signs past 2^24 | NOT WITHIN: user-side key misuse, no protocol bug. WITHIN, "Direct loss of funds", only if the protocol promised and failed to enforce the cap |
| Merkle batch accepted with a leaf replayed, reordered or under another sender | WITHIN, "Direct loss of funds" (Critical) |
| Compressed lane block expands without bound on decode | WITHIN, "Crash or halt of ≥1/3 of validators" (High), or the 10%–1/3 row (Medium) by reach |
| Hint decoder accepts several encodings of one signature | NOT WITHIN as described: no listed impact follows from a second wire form. WITHIN, chain-split row, if nodes hash the wire form and disagree |
| Batching prototype keeps signed roots in validator memory, outside consensus; validators disagreed on the AppHash once under overload (flagged cell) | WITHIN, "Unintended permanent chain split requiring hard fork" (High). As it stands NOT WITHIN: the prototype exists only on this experiment branch |
| Held block lookup waits up to 100 ms per block a proposer withholds from one validator before asking a peer | NOT WITHIN: delays one validator's execution, not block production, and the 2.5 s row excludes malicious proposers; the proposer row needs ≥10 minutes |
| Signature segregation: a 2f+1 quorum includes an unauthorized transaction that pruned nodes cannot detect | NOT WITHIN: needs a colluding validator supermajority, which no impact row covers |
| Unsound aggregation proof admits forged signatures | WITHIN, "Direct loss of funds" (Critical) |
| `fips204`, `slh-dsa`, `fn-dsa`, `lms-signature` are unaudited | NOT WITHIN: no demonstrated impact. A concrete forgery or crash found in one would fall under the fund-loss or validator-crash rows |

## Crates

| Crate | Use | Maturity |
|---|---|---|
| `fips204` 0.4.6 | ML-DSA-44 | unaudited (Team A's choice; `aws-lc-rs` is audited but lacks the SIP-5 context string) |
| `slh-dsa` 0.2.0 | SLH-DSA | unaudited |
| `fn-dsa` 0.4.0 | FN-DSA-512 | unaudited, draft standard |
| `lms-signature` 0.1.0-rc.2 | LMS | release candidate, unaudited |
| `zstd` 0.14.5, `lz4_flex` 0.14.2 | compression | widely deployed |
| Winterfell 0.13.1 | STARK proxy, run outside this tree | research library |

## Not done

- The knee was not found for FN-DSA-512 (no-op, CLOB), the batched variants,
  SLH-DSA-128s or classical: their top step passed. SLH-DSA unbatched ran
  to 5,000 tx/s no-op, 1,500 ERC-20 and no CLOB, limited by presigning time.
- The root cause of the flagged batch-16 AppHash disagreement was not
  established; the logs of that network are gone and the repeat agreed.
- N=25 and N=50 ran on one host. One validator per node was not run, so
  N=50 is host-bound and N=25 partly so.
- Harbor wire bytes are sealed frames, not packets.
- Erasure-coded and direct-to-owner dissemination, vote coalescing,
  signature segregation and SLH-DSA-128-24 were not built.
- No prover for real ML-DSA or SLH-DSA verification was run; LaBRADOR was
  not run; XMSS was not measured.
- `scripts/conformance.sh` was not run: the specs checkout is not on the
  machines used.

## Reproducing

```
cargo run --release -p seth-pqbytes -- compress target/race/presigned/mldsa44-*.txs
cargo run --release -p seth-pqbytes -- mldsa target/race/presigned/mldsa44-*.txs
cargo run --release -p seth-pqbytes -- slh 1024
cargo run --release -p seth-pqbytes -- batch
cargo run --release -p seth-pqbytes -- schemes
PQ_RACE_DIR=$PWD/target/race PQ_RACE_OUT=$PWD/pq-bytes/race.json SIZES=6 \
  VARIANTS="sip5 sip5-local sip5-fn sip5-fn-local" RATES="2000 4000" \
  STEP_SECS=120 scripts/pq-race.sh
```

Harbor, N=6 matrix and committee sizes (rates per variant are in
`pq-bytes/harbor/README`):

```
SIZES=6 STEP_SECS=120 ACCOUNTS=5000 WORKLOADS=noop \
  VARIANTS="sip5 sip5-fetch sip5-fn sip5-b16 sip5-b64 sip5-slh sip5-slh-b16 sip5-slh-b64 tree-classical" \
  scripts/pq-race.sh
SIZES="6 12 25 50" STEP_SECS=120 WORKLOADS=noop \
  VARIANTS="sip5 sip5-ed sip5-ed-fetch tree-classical" scripts/pq-race.sh
```

Bench outputs are in `pq-bytes/*.json`, Harbor results in
`pq-bytes/harbor/`.
