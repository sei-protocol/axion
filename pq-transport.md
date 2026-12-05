# Post-quantum transport, consensus signatures and hash-only accounts

Every number is tagged **[measured]** or **[modelled]**. Measured Harbor
numbers come from the JSON under `pq-transport/raw/harbor/`, one file per
cell, each stamped with the commit it ran; the appendix prints every step.

## 1. Answers

**Can SLH-DSA-only accounts reach 100k tx/s?** Yes with SLH-DSA-128s, only
when almost all flow is batched. Not with SLH-DSA-192f.

| Accounts | Committee | N | Sender mix | Highest passing step | Next step |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | ML-DSA-87 | 6 | 98% of flow from makers, 25 tx per signature | 99,723 of 100,000 tx/s, p50 457 ms, p99 797 ms **[measured]** | not run |
| SLH-DSA-SHA2-128s | ML-DSA-87 | 25 | same | 99,319 of 100,000 tx/s, p50 512 ms, p99 679 ms **[measured]** | not run |
| SLH-DSA-SHA2-128s | ML-DSA-87 | 40 | same | 99,062 of 100,000 tx/s, p50 509 ms, p99 760 ms **[measured]** | not run |
| SLH-DSA-SHA2-128s | SLH-DSA-SHA2-192f (hash-only chain) | 6 | same | 99,615 of 100,000 tx/s, p50 570 ms, p99 849 ms **[measured]** | not run |
| SLH-DSA-SHA2-128s | ML-DSA-87 | 6 | 80% from makers, 4.2 tx per signature | 15,931 of 16,000 tx/s, p99 637 ms **[measured]** | 32,000 fails: 23,141 included **[measured]** |
| SLH-DSA-SHAKE-192f | ML-DSA-87 | 25 | 98% from makers | 31,855 of 32,000 tx/s, p50 535 ms, p99 841 ms **[measured]** | 48,000: 47,045 included, 1.3% refused, p99 1,068 ms; 64,000 fails **[measured]** |
| SLH-DSA-SHAKE-192f | SLH-DSA-SHA2-192f (hash-only chain) | 25 | 98% from makers | 31,852 of 32,000 tx/s, p50 625 ms, p99 857 ms **[measured]** | 64,000 fails: 12,256 included **[measured]** |
| SLH-DSA-SHAKE-192f | ML-DSA-87 | 25 | unbatched | 1,990 of 2,000 tx/s, p99 755 ms, 359 of 800 cores **[measured]** | not run |
| ML-DSA-87 | ML-DSA-87 | 25 | 98% from makers | 99,642 of 100,000 tx/s, p50 473 ms, p99 652 ms **[measured]** | N=6: 127,421 of 128,000 **[measured]** |
| ML-DSA-87 | ML-DSA-87 | 40 | 98% from makers | 99,125 of 100,000 tx/s, p50 486 ms, p99 617 ms **[measured]** | not run |

"98% from makers" means 98% of transactions come from senders that each
send 500 tx/s and sign one `PQBatchTx` per 100 ms; the other 2% are single
transactions with their own signature. The sender mix decides the answer:
at 4.2 transactions per signature SLH-DSA-128s stops between 16,000 and
32,000 tx/s at N=6, and unbatched SLH-DSA-192f costs 1.14 MB of wire and
0.18 cores per transaction per second at N=25 **[measured]**.

**Does the verification cache help more?** No further: it already brings a
validator to one verification per signature (pq-scale). What is left is
that every validator verifies every signature once, which is what bounds
SLH-DSA-192f accounts: validator CPU grows by about 146 cores per 16,000
tx/s at N=25 and reaches 467 of 800 cores at 48,000 tx/s **[measured]**.
Removing that needs network-wide verify-once, which changes the trust
model and is not recommended (section 8).

**Does a better transport help?** For bytes, yes, where messages are small:
at N=25 with the ed25519 committee, TLS records instead of SecretConnection's
fixed 1,044-byte frames cut 28.1 to 5.0 MB/s per validator at 5,000 tx/s
**[measured]**. For post-quantum committees the messages are large and
already fill frames, so TLS saves 4 to 11% of bytes and 15 to 36% of CPU
**[measured]**. It does not change which scheme reaches 100k tx/s.

**Validator signatures.** ML-DSA-87 as primary and SLH-DSA-SHA2-192f as the
hash-based backup both hold the 50 ms tick at N=6, N=25 and N=40, the
second only with one Merkle-root signature per tick and at six times the
wire (317 against 49 MB/s per validator at N=40 **[measured]**). A live forward-only switch from
ML-DSA-87 to SLH-DSA-SHA2-192f needs no restart and loses no road.
SLH-DSA-SHAKE-192f signs in 63 to 64 ms in the Rust library used and
misses the tick whatever the batching **[measured]**.

N=40 replaces the N=50 first planned, on the owner's instruction that no
network exceed 40 validators; N=50 was never measured.

## 2. Setup

- Branch `masih/1796492041-pq-transport`, based on `masih/1796462283-pq-scale`
  ([60879b9](https://github.com/sei-protocol/seth/commit/60879b9c595dea34468d697f7c53c3fe0454cf7b))
  merged with main at
  [e58aa7d](https://github.com/sei-protocol/seth/commit/e58aa7db08c870635854437fe2a298405c43ac10),
  which has the held lane block fix
  ([PR 368](https://github.com/sei-protocol/seth/pull/368)).
- Harbor, EKS eu-central-1, namespace `eng-masih`. One validator per
  c7i.8xlarge node (32 vCPU), the follower on its own node, the load
  generator on a c7i.24xlarge. N=6 has 192 validator vCPU, N=25 800, N=40
  1,280.
- Each step offers a fixed rate for 60 or 120 s. A step passes when
  inclusion is within 1% of offered, p99 finality is under 2 s, every
  validator reports the same AppHash at the checked height, and the
  follower keeps up. "Cores" is the sum over validators.
- "MB/s per validator" is bytes written to peer sockets, after framing, by
  the first validator; "B/tx" is all validators' written bytes over
  included transactions.
- Commits stamped on cells:
  [dbf056d](https://github.com/sei-protocol/seth/commit/dbf056d),
  [0c3b0b3](https://github.com/sei-protocol/seth/commit/0c3b0b3),
  [4075204](https://github.com/sei-protocol/seth/commit/4075204a78f4a4e6bc473fa61552385810ff711f),
  [852c000](https://github.com/sei-protocol/seth/commit/852c000),
  [14c4615](https://github.com/sei-protocol/seth/commit/14c4615),
  [f418a42](https://github.com/sei-protocol/seth/commit/f418a42). TLS cells
  from [3b0dd9d](https://github.com/sei-protocol/seth/commit/3b0dd9d30745a8dba42e481453adbbb2a16fa521)
  on (4075204 and later) use the CNSA-only profile; earlier TLS cells used
  the rustls defaults.
- Before: the pq-bytes report (branch `masih/1796453199-pq-bytes`) is the
  baseline for SecretConnection at N=6/12/25/50 on one shared host.

## 3. Transport

`SETH_TRANSPORT=tls` selects TLS 1.3 (rustls with aws-lc-rs) over two
sockets per peer: control (votes, QCs, consensus) and bulk (lane proposals,
block fetch). SecretConnection stays the default and its framing is
untouched, so a Seth network can run either. The validator handshake claim
is kept as an application-layer binding, signed over the TLS exporter
value.

| N=25, committee, load | SecretConnection | TLS | Change |
|---|---|---|---|
| ed25519, 5,000 tx/s, MB/s per validator | 28.1 | 5.0 | -82% **[measured]** |
| ed25519, 5,000 tx/s, cores | 56.8 | 55.1 | -3% **[measured]** |
| ed25519, 5,000 tx/s, p50 / p99 ms | 213 / 452 | 260 / 475 | +47 / +23 **[measured]** |
| ed25519, 20,000 tx/s, MB/s per validator | 30.2 | 6.7 | -78% **[measured]** |
| ML-DSA-65, 2,000 tx/s, MB/s per validator | 22.9 | 20.3 | -11% **[measured]** |
| ML-DSA-65, 2,000 tx/s, cores | 23.6 | 20.0 | -15% **[measured]** |
| SLH-DSA-SHA2-192f per tick, 2,000 tx/s, MB/s | 155.5 | 149.3 | -4% **[measured]** |
| SLH-DSA-SHA2-192f per tick, 2,000 tx/s, cores | 75.3 | 48.4 | -36% **[measured]** |
| SLH-DSA-SHA2-192f per tick, p50 / p99 ms | 409 / 582 | 386 / 532 | -23 / -50 **[measured]** |

At N=6 the same pattern holds: SLH-DSA-SHA2-192f per tick writes 24.4 MB/s
on 7.0 cores over SecretConnection and 23.4 MB/s on 6.0 cores over TLS;
SLH-DSA-128s accounts at 100,000 tx/s write 42.5 against 41.2 MB/s
**[measured]**. TLS did not lower finality for small-message committees:
the ed25519 p50 rose by 47 ms, which I did not root-cause.

**Votes to the lane owner** (`SETH_LANE_VOTES=owner`, ed25519 committee
only; the owner forwards each LaneQC). At N=25 and 5,000 tx/s over
SecretConnection it cuts 28.1 to 6.5 MB/s per validator and 56.8 to 26.6
cores, and adds 75 ms to p50 (213 to 288 ms). Over TLS it cuts 5.0 to 2.8
MB/s and 55.1 to 26.1 cores with p50 260 to 267 ms **[measured]**. It does
not apply to a post-quantum committee, which already sends one tip vote
per tick for all lanes. At N=40 over TLS it cuts 11.7 to 6.0 MB/s per
validator and 190 to 66 cores at 5,000 tx/s (p50 284 to 236 ms), and 13.5
to 7.5 MB/s and 234 to 99 cores at 20,000 tx/s (p50 241 to 290 ms)
**[measured]**.

**Defect found and fixed: two-socket start-up.** The bulk socket was paired
with its control socket by node key and both were dialled at once, so a
redialled bulk socket could be handed to a control socket the peer had
given up. At N=25 this left the committee in view changes for up to a
minute after start and spoiled the first step of six TLS cells (named in
the appendix; none diverged). Fixed in
[14c4615](https://github.com/sei-protocol/seth/commit/14c4615): the bulk
socket follows the control one and names it by its exporter challenge.
Cells rerun after the fix started cleanly, with one exception that
puts one attribution in doubt: per-vote SLH-DSA-SHA2-192f stalled at
start both at N=25 before the fix and in one of two runs at N=40 after
it, so that stall may belong to per-vote SLH-DSA signing, not to the
pairing.
Immunefi: NOT WITHIN the [policy](https://github.com/sei-protocol/immunefi/tree/main/program).
The deciding exclusion is "All other Giga functionality is out of scope",
which names "The Autobahn multi-proposer consensus protocol"; the code is
also experiment-only and behind a switch.

**What a specs or sei-chain change would need.** A transport version in the
peer handshake so both framings can coexist; the two-plane stream mapping;
the exporter-bound validator claim; and, for votes to the lane owner, the
rule that the owner must forward LaneQCs and how peers fetch one from a
silent owner.

## 4. Consensus signatures

Lane blocks, tip votes (one per tick for all lanes), prepare, commit and
app votes and their QCs are signed with the committee's scheme. All cells
below: 2,000 tx/s noop, ML-DSA-44 accounts, CNSA-profile TLS, 60 s steps,
AppHash agreed and follower kept up on every step listed.

### Sizes and single-operation cost

| Scheme | Signature bytes | Sign in a validator | Verify in a validator | QC of 2f+1 signatures, N=25 | N=40 |
|---|---|---|---|---|---|
| ML-DSA-44 | 2,420 | 0.1 ms **[measured]** | 0.04 ms **[measured]** | 41 kB **[modelled]** | 65 kB **[modelled]** |
| ML-DSA-65 | 3,309 | 0.2 ms **[measured]** | 0.05 ms **[measured]** | 56 kB **[modelled]** | 89 kB **[modelled]** |
| ML-DSA-87 | 4,627 | 0.22 ms **[measured]** | 0.08 ms **[measured]** | 79 kB **[modelled]**; mean AppQC message 80 kB **[measured]** | 125 kB **[modelled]** |
| SLH-DSA-SHA2-192f | 35,664 | 14.7 ms **[measured]** | 0.89 ms **[measured]** | 606 kB **[modelled]**; mean AppQC message 608 kB **[measured]** | 963 kB **[modelled]** |
| SLH-DSA-SHAKE-192f | 35,664 | 63.4 ms **[measured]** | 4.9 ms **[measured]** | 606 kB **[modelled]** | 963 kB **[modelled]** |

**ML-DSA parameter set.** 44, 65 and 87 are indistinguishable in finality
and CPU at N=6 and N=25; 87 costs 24.5% more bytes than 65 and 54% more
than 44 at N=25 (25.5 against 20.3 and 16.5 MB/s per validator)
**[measured]**. I would pick ML-DSA-87: it is the only parameter set CNSA
2.0 lists, and its cost is bytes the transport carries without effect on
finality.

### Per-vote signing against one Merkle-root signature per tick

| N | Committee | Per-vote: p50 / p99 ms | roads per 60 s | signs/s | MB/s | cores | Per-tick: p50 / p99 ms | roads per 60 s | signs/s | MB/s | cores |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6 | ML-DSA-44 | 204 / 326 | 300 | 56.6 | 6.4 | 3.2 | 302 / 436 | 300 | 21.0 | 6.4 | 3.1 |
| 6 | ML-DSA-65 | 212 / 342 | 300 | - | 6.8 | 3.3 | 311 / 498 | 300 | - | 6.8 | 3.1 |
| 6 | ML-DSA-87 | 202 / 317 | 300 | 56.8 | 7.5 | 3.3 | 317 / 492 | 300 | 20.9 | 7.5 | 3.2 |
| 6 | SLH-DSA-SHA2-192f | 515 / 730 | 264 to 267 | 53 | 22.2 | 9.7 | 351 / 518 | 300 | 20.9 | 23.4 | 6.0 |
| 6 | SLH-DSA-SHAKE-192f | 14,670 / 17,040 | 20 | 13.5 | 8.4 | 8.8 | 3,000 to 5,000 / 5,100 to 7,300 | 65 to 79 | 13.7 | 12.6 | 9.7 |
| 25 | ML-DSA-87 | 227 / 453 | 300 | 58.4 | 25.5 | 21.7 | 306 / 456 | 300 | 20.8 | 25.1 | 19.2 |
| 25 | SLH-DSA-SHA2-192f | 794 / 1,123 | 186 | 48.2 | 111.0 | 67.8 | 384 / 532 | 300 | 20.2 | 149.4 | 48.4 |
| 25 | SLH-DSA-SHAKE-192f | 19,700 / 23,900 | 16 | 13.0 | 29.9 | 68.6 | 7,200 / 9,800 | 50 | 12.7 | 50.2 | 72.3 |
| 40 | ML-DSA-87 | 251 / 476 | 300 | 58.1 | 50.2 | 47.0 | 304 / 431 | 300 | 20.8 | 49.2 | 40.3 |
| 40 | SLH-DSA-SHA2-192f | 1,335 to 1,486 / 2,320 to 2,680 (one of two runs stalled at road 23) | 135 to 143 | 43.7 | 192 to 198 | 137.5 | 487 / 648 (after a live switch) | 296 to 297 | 20.1 | 317 | 116 |
| 40 | SLH-DSA-SHAKE-192f | not run | - | - | - | - | 13,400 / 19,200 (after a live switch) | 31 | 11.8 | 83.0 | 152 |

All **[measured]**; a road is due every 200 ms, so 300 per 60 s is full
pace.

- **SLH-DSA-SHA2-192f needs the batching.** Per vote it signs about 50
  times a second at 14.7 ms, 0.7 of a core held under the node's state
  lock, and roads fall to 62% of pace at N=25 and 45 to 48% at N=40, where p99
  passes 2 s and one of two runs stopped making roads at road 23 (cause
  not established; no divergence). Per tick it signs 20 times
  a second, 0.3 of a core, 29% of the 50 ms tick, and holds full pace at N=6 and N=25 and 99% at
  N=40.
- **ML-DSA does not need it.** Batching adds about 100 ms to p50 at N=6
  and 80 ms at N=25, because a prepare and a commit vote each wait for the
  next tick, and saves nothing measurable.
- **SLH-DSA-SHAKE-192f misses the tick either way.** One signature takes
  63 to 64 ms, longer than the tick. The PQ channel quoted 42 ms (CIRCL)
  and 23 ms (gmsm) for 192f; only a signer well under 50 ms, in practice
  about 20 ms, would hold the tick. SHA2-192f does today.
- **Bytes.** A batched signature adds its Merkle path: 72 bytes for 3
  leaves, 104 for 8, 200 for 64 **[measured]**. Per-tick SLH writes more
  per second than per-vote only because it completes more roads.

Signing and verifying microbenchmarks of the batch itself are in
`raw/vote-batch-micro.json`: for 8 votes SLH-DSA-SHA2-192f signs in 54.7 ms
batched against 421.8 ms, and verifies in 4.1 ms against 27.4 ms
**[measured, one core, development machine]**.

### Under load

With an SLH-DSA-SHA2-192f committee per tick at N=25, ML-DSA-44 accounts at
98% maker flow: 63,426 of 64,000 tx/s, p50 504 ms, p99 705 ms, 154.8 MB/s
per validator, 138 cores **[measured]**. The committee's own traffic is
about 149 MB/s per validator whatever the load **[measured]**, so the
hash-based committee is a fixed wire cost, not a throughput limit, at
these rates. At N=40 the committee's traffic is 317 MB/s per validator
and it starts to cost pace under load: with SLH-DSA-SHAKE-192f accounts at
32,000 tx/s roads fall to 264 of 300 **[measured]**.

### Live switch ML-DSA-87 to SLH-DSA-192f

`--consensus-switch 2:slh192f-sha2` puts the change at the start of epoch
2. No node restarts; AppHash agreed and the follower kept up on every step
**[measured]**.

| N | To | Before p50 / p99 ms | Switch step | After | Roads per 60 s after |
|---|---|---|---|---|---|
| 6 | SHA2, per tick | 313 / 505 | 315 / 498 | 344 to 353 / 518 to 521 | 300 |
| 25 | SHA2, per tick | 295 / 431 | 308 / 491 | 385 to 397 / 540 to 546 | 300 |
| 25 | SHA2, per vote | 278 / 495 | 314 / 927 | 790 to 796 / 1,091 to 1,120 | 187 to 189 |
| 40 | SHA2, per tick | 307 / 450 | 322 / 583 | 483 to 490 / 629 to 667 | 296 to 297 |
| 6 | SHAKE, per tick | 311 / 447 | 327 / 2,569 | 4,391 to 4,596 / 6,156 to 6,424 | 71 to 73 |
| 25 | SHAKE, per tick | 295 / 444 | 309 / 6,201 | 6,871 to 7,094 / 9,222 to 9,356 | 51 to 52 |
| 40 | SHAKE, per tick | 300 / 433 | 316 / 9,934 | 13,401 / 19,202 | 31 |

A rollback is refused when the schedule is loaded (test
`a_schedule_never_returns_to_a_scheme_it_has_left`; section 7).

### Where the SLH-DSA bytes go, and what a QC should carry

At N=25 with SLH-DSA-SHA2-192f per tick, bytes sent by stream kind over 60
s **[measured]**: app QCs 51% (76 MB/s per validator), lane proposals 14%,
tip votes 12%, consensus messages 9%, commit QCs 8%, app votes 3%. With
ML-DSA-87 app QCs are 40% of 25 MB/s.

Neither ML-DSA nor SLH-DSA has an aggregation scheme, so a QC is a signer
bitmap plus 2f+1 individual signatures; the sizes are in the table above.
What can be saved is repetition, not aggregation:

1. Every validator forwards each AppQC to every peer. Sending an AppQC only
   to peers that have not shown it (or sending its hash first) would
   remove most of the 51% **[modelled]**.
2. With per-tick batching a signer's prepare, commit, app and tip votes of
   one tick carry the same root signature. A peer sent several QCs of the
   same tick needs each signer's root signature once, then a 100 to 200
   byte path per vote. Not built.

### Design of the per-tick batch

With `SETH_VOTE_BATCH=tick` a member of a post-quantum committee signs once
per 50 ms tick. The leaves of the tick are whatever it has to sign: its own
lane block, its tip vote (which already covers every lane), and the
prepare, commit and app votes it decided on since the last tick. It hashes
each as a domain-separated leaf, builds a Merkle tree, signs the root under
its own tag, and attaches to each message the root signature, the leaf
index, the tree width and the sibling path. A verifier that sees a
signature longer than the scheme's rebuilds the root from the message and
the path and checks the one root signature, which the verification cache
then remembers for the other messages of the same tick.

A vote the validator has decided on but not yet signed is parked in memory:
it is neither persisted nor sent. A crash before the tick therefore leaves
no signature behind, and after a restart the validator decides again from
its persisted state as it does today. A parked vote is dropped if its view
has moved on by the time the tick comes.

Not batched: proposals (one leader), timeout votes (rare), and the lane
votes of the ed25519 committee, which are cheap to sign.

### Safety edges

**Equivocation stays attributable to one vote.** Evidence is two
conflicting votes, each with its own root signature and path. Each proves
that the validator signed a root committing to exactly that vote at that
leaf: leaves and inner nodes are hashed under different prefixes and the
root is signed under a tag no single message uses, so a root cannot be
passed off as a vote, nor an inner node as a leaf. The two votes need not
come from the same batch. Evidence costs two signatures and two paths, 200
bytes more than today for a 64-leaf tick **[measured]**.

**A lost or partial batch stalls nothing.** No message needs its siblings:
every one verifies alone from its own path. A validator that receives the
tip vote of a tick and not the commit vote counts the tip vote. Lanes stay
independent because the tip vote already was one message for all lanes.

**What it costs.** A prepare or commit vote waits for the next tick, up to
50 ms each, so a road can take up to 100 ms longer when signing was not the
limit. Signing still happens under the node's state lock.

**QC reuse.** A QC holds one vote per signer, so inside one QC there is
nothing to share. Across the QCs of one tick there is: a validator's
prepare vote, commit vote, app vote and tip vote of a tick carry the same
root signature, so a peer that is sent all of them needs that signature
once. This is not built; today each vote in each QC repeats the root
signature, and the bytes below show what that costs.

## 5. Accounts

All cells: noop unless said, CNSA-profile TLS, ML-DSA-87 committee signing
per tick unless said, AppHash agreed and follower kept up on every step.

### Per-transaction cost of one signature shared by a batch

From `raw/batch-table.json` **[measured, one core, development machine]**:

| Scheme | Unbatched B/tx | Sign | Verify | 64 tx per signature: B/tx | Verify per tx |
|---|---|---|---|---|---|
| ML-DSA-87 | 4,768 | 345 µs | 115 µs | 214 | 3.5 µs |
| SLH-DSA-SHAKE-192f | 35,805 | 76 ms | 4.0 ms | 699 | 65 µs |
| SLH-DSA-SHAKE-192s | 16,365 | 1.72 s | 1.45 ms | 396 | 7.2 µs |

SLH-DSA-SHAKE-192s was not raced on Harbor: at 1.72 s per signature a maker
cannot sign one batch per 100 ms, so it suits cold wallets, not flow.

### Races

| N | Accounts | Mix | Offered tx/s | Included tx/s | p50 / p99 ms | Written B/tx | MB/s per validator | Cores | Commit |
|---|---|---|---|---|---|---|---|---|---|
| 6 | ML-DSA-44 | 98% makers, SecretConnection | 128,000 | 127,540 | 453 / 589 | 1,198 | 25.5 | 49.6 | 0c3b0b3 |
| 6 | ML-DSA-44 | 98% makers | 128,000 | 127,449 | 466 / 853 | 1,154 | 24.5 | 48.0 | 0c3b0b3 |
| 6 | ML-DSA-44 | 80% makers | 64,000 | 63,730 | 416 / 708 | 4,192 | 44.5 | 31.8 | 0c3b0b3 |
| 6 | ML-DSA-87 | 98% makers | 128,000 | 127,421 | 542 / 904 | 1,680 | 35.7 | 56.0 | 852c000 |
| 6 | ML-DSA-87 | unbatched | 32,000 | 31,867 | 515 / 753 | 28,795 | 152.9 | 68.6 | 852c000 |
| 6 | SLH-DSA-128s | 98% makers, SecretConnection | 100,000 | 99,723 | 457 / 797 | 2,556 | 42.5 | 54.8 | 0c3b0b3 |
| 6 | SLH-DSA-128s | 98% makers | 100,000 | 99,566 | 595 / 951 | 2,482 | 41.2 | 54.3 | 0c3b0b3 |
| 6 | SLH-DSA-128s | 80% makers, SecretConnection | 16,000 | 15,931 | 379 / 637 | 13,190 | 35.0 | 22.0 | 0c3b0b3 |
| 6 | SLH-DSA-128s | 80% makers, SecretConnection | 32,000 | 23,141 (fails) | 488 / 754 | 16,270 | 62.8 | 40.0 | 0c3b0b3 |
| 6 | SLH-DSA-SHAKE-192f | 98% makers | 32,000 | 31,824 | 567 / 863 | 9,460 | 50.2 | 70.3 | 852c000 |
| 6 | SLH-DSA-SHAKE-192f | 98% makers | 64,000 | 23,387 (fails) | 843 / 2,850 | 16,874 | 65.8 | 108.3 | 852c000 |
| 6 | SLH-DSA-SHAKE-192f | unbatched | 2,000 | 1,991 | 545 / 693 | 222,470 | 73.8 | 99.2 | 852c000 |
| 6 | SLH-DSA-SHAKE-192f on an SLH-DSA-SHA2-192f committee | 98% makers | 32,000 | 31,792 | 641 / 971 | 12,399 | 65.7 | 75.3 | 852c000 |
| 6 | SLH-DSA-128s on an SLH-DSA-SHA2-192f committee (hash-only chain) | 98% makers | 100,000 | 99,615 | 570 / 849 | 3,432 | 57.0 | 56.7 | 852c000 |
| 25 | ML-DSA-87 | 98% makers | 100,000 | 99,642 | 473 / 652 | 11,575 | 46.1 | 179.7 | 4075204 |
| 25 | ML-DSA-87 | unbatched | 16,000 | 15,940 | 390 / 523 | 149,720 | 95.5 | 122.6 | 4075204 |
| 25 | ML-DSA-87, ERC20 | 98% makers | 64,000 | 63,424 | 475 / 717 | 16,208 | 41.1 | 197.1 | 852c000 |
| 25 | ML-DSA-87, CLOB | 98% makers | 64,000 | 50,440 (fails) | 589 / 1,023 | 17,989 | 36.3 | 314.2 | 852c000 |
| 25 | SLH-DSA-128s | 98% makers | 100,000 | 99,319 | 512 / 679 | 14,815 | 58.9 | 216.0 | 14c4615 |
| 25 | SLH-DSA-SHAKE-192f | 98% makers | 32,000 | 31,855 | 535 / 841 | 52,947 | 67.5 | 292.0 | 14c4615 |
| 25 | SLH-DSA-SHAKE-192f | 98% makers | 48,000 | 47,045 (1.3% refused) | 677 / 1,068 | 48,399 | 91.1 | 466.7 | 14c4615 |
| 25 | SLH-DSA-SHAKE-192f | 98% makers | 64,000 | 20,460 (fails) | 585 / 1,882 | 98,660 | 80.7 | 346.4 | 852c000 |
| 25 | SLH-DSA-SHAKE-192f | unbatched | 2,000 | 1,990 | 534 / 755 | 1,144,610 | 91.1 | 359.3 | 4075204 |
| 25 | SLH-DSA-SHAKE-192f on an SLH-DSA-SHA2-192f committee | 98% makers | 32,000 | 31,852 | 625 / 857 | 149,043 | 189.9 | 332.3 | 14c4615 |
| 25 | SLH-DSA-SHAKE-192f on an SLH-DSA-SHA2-192f committee | 98% makers | 64,000 | 12,256 (fails) | 654 / 1,952 | 402,889 | 197.5 | 356.6 | 14c4615 |
| 40 | ML-DSA-87 | 98% makers | 100,000 | 99,125 | 486 / 617 | 28,408 | 70.4 | 303.7 | f418a42 |
| 40 | SLH-DSA-128s | 98% makers | 100,000 | 99,062 | 509 / 760 | 33,549 | 83.1 | 357.9 | f418a42 |
| 40 | SLH-DSA-SHAKE-192f on an SLH-DSA-SHA2-192f committee | 98% makers | 16,000 | 15,833 | 613 / 784 | 805,852 | 319.0 | 324.1 | f418a42 |
| 40 | SLH-DSA-SHAKE-192f on an SLH-DSA-SHA2-192f committee | 98% makers | 32,000 | 31,637 (1.1% short) | 763 / 1,038 | 418,089 | 330.7 | 574.9 | f418a42 |

All **[measured]**. The highest step shown for a passing cell is the
highest run, not a knee, unless a failing step follows it.

- **SLH-DSA-128s reaches 100,000 tx/s at N=6, N=25 and N=40** at 25
  transactions per signature, on 216 of 800 cores at N=25 and 358 of 1,280
  at N=40.
- **SLH-DSA-SHAKE-192f stops near 48,000 tx/s at N=25 and between 32,000
  and 64,000 at N=6.** Validator CPU grows by about 146 cores per 16,000
  tx/s at N=25, since each of the 25 validators verifies every 4 to 5 ms
  signature once; at 48,000 tx/s validators average 18.7 of 32 vCPU. The
  failing steps end with senders refused for having 1,000 transactions
  admitted and not yet executed. Raising the recovery pool from 8 to 20
  threads (`SETH_RECOVER_THREADS`) did not move it. The exact limiter at
  64,000 tx/s is not identified.
- **A fully hash-only chain** (SLH-DSA accounts and an SLH-DSA-SHA2-192f
  committee) reaches 99,615 of 100,000 tx/s at N=6 with SLH-DSA-128s
  accounts. With SLH-DSA-SHAKE-192f accounts it passes 32,000 tx/s at N=6
  and N=25 and is 1.1% short of it at N=40; the committee adds about 120
  MB/s per validator at N=25 and 100 ms to p50. SLH-DSA-128s accounts on
  the SLH committee were not run at N=25 or N=40.
- **ERC20 and CLOB.** ML-DSA-87 passes 64,000 tx/s ERC20 at N=25. CLOB
  stops between 32,000 and 64,000 tx/s with 314 cores busy, which is
  execution, not signatures; its 32,000 step is not usable because the
  load started before SIP-5 registration opened. SLH-DSA-192f ERC20 and
  CLOB cells did not run: a 192f `PQBatchTx` of contract calls was refused
  with "transaction gas limit too high (cap: 16777216, tx: 19824824)". The
  transaction gas cap therefore bounds how many contract calls one 192f
  signature can cover. SLH-DSA-128s ERC20 and CLOB at 8,000 tx/s are in
  pq-scale and were not repeated.
- **AppHash.** No step of any cell diverged, including every batched
  overload step; the divergence the pq-bytes session saw once did not
  reappear.

### The modelled wire floor, checked

pq-scale modelled an SLH-DSA-128s validator at 100,000 tx/s as 793 MB/s
unbatched, 170 MB/s at 80% batched and 42 MB/s at 98% batched
**[modelled]**.

- 98% batched: 42.5 MB/s (SecretConnection) and 41.2 MB/s (TLS) at N=6
  **[measured]**; confirmed. At N=25 it is 58.9 MB/s **[measured]**, the
  difference being the ML-DSA-87 committee's own 25 MB/s.
- 80% batched: 35.0 MB/s at 16,000 tx/s **[measured]**, which scales to
  219 MB/s at 100,000 **[modelled]**, above the 170 modelled; the
  measurement includes SecretConnection padding and committee traffic. The
  rate itself was not reached.
- Unbatched SLH-DSA-128s was not rerun here; pq-scale's knee is 4,000 tx/s.

### Load generator fault, fixed

Until [852c000](https://github.com/sei-protocol/seth/commit/852c000) the
load generator sent a sender's batches concurrently, so one could overtake
another and be refused with "bad nonce". It spoiled the first 64,000 tx/s
SLH-DSA-192f step at N=25 (cell `n25-tls-slh192f-b98-noop`); the step was
rerun after the fix and still fails, for the reason above.

## 6. NSA CNSA 2.0

### What NSA lists

From the [CNSA 2.0 FAQ, October 2026, Ver. 2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
(text saved in `pq-transport/cnsa/faq.txt`), which repeats the table of the
[September 2022 advisory](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF)
(`pq-transport/cnsa/csa.txt`) with the final FIPS names:

| Algorithm | Function | Specification | Parameters |
|---|---|---|---|
| AES | Symmetric block cipher for information protection | FIPS PUB 197 | "Use 256-bit keys for all classification levels." |
| ML-KEM | Asymmetric algorithm for key establishment | FIPS PUB 203 | "ML-KEM-1024 for all classification levels." |
| ML-DSA | "Asymmetric algorithm for digital signatures in any use case, including signing firmware and software" | FIPS PUB 204 | "ML-DSA-87 for all classification levels." |
| SHA | Condensed representation of information | FIPS PUB 180-4 | "Use SHA-384 or SHA-512 for all classification levels." |
| LMS and XMSS | "Asymmetric algorithm for digitally signing firmware and software" | NIST SP 800-208 | "All parameters approved for all classification levels. LMS SHA-256/192 is recommended." |

On the hash-based schemes the FAQ says:

> Q: Can I use HSS or XMSSMT from NIST SP 800-208?
> A: From NIST SP 800-208, NSA has only approved LMS and XMSS for use in NSS.
> The multi-tree algorithms HSS and XMSSMT are not allowed.

> Q: Can I use SLH-DSA (aka SPHINCS+) to sign software?
> A: While SLH-DSA is hash-based, it is not part of CNSA and is not approved
> for any use in NSS.

NSA gives no reason for leaving SLH-DSA out. Neither document says why, and
the 2022 advisory does not mention it. The nearest general statement is:

> Q: Will NSA add more selections to CNSA in the future?
> A: NSA does not currently plan to add future NIST post-quantum standards to
> CNSA. Circumstances could change, but adding more algorithms generally
> makes interoperability more complex.

SLH-DSA is a final NIST standard, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final),
published August 13, 2024.

The FAQ also places this use outside what CNSA covers. It lists "Distributed
ledgers or blockchains" among the areas with "no generally approved
solutions", and says:

> Q: What does this mean for cryptocurrencies?
> A: Cryptocurrencies are typically not considered NSS, primarily because
> they are not operated or managed by the U.S. Government. Thus, they are
> not an NSA responsibility. In general, communities that support or operate
> cryptocurrencies are making their own risk determinations, timelines,
> algorithm selections, and transition plans, and they may choose whether to
> follow NSA public guidance.

So "CNSA-compliant" below means "uses only the algorithms and parameters
CNSA 2.0 lists, for a use it lists them for". It is not an NSA approval of
the protocol.

### Grades

| Variant | Grade | Why |
|---|---|---|
| ML-DSA-87 votes, QCs and accounts | Compliant algorithm | The one general-purpose signature CNSA lists. Pure ML-DSA is used, not HashML-DSA, which the FAQ does not allow. See the hashing row. |
| ML-DSA-44, ML-DSA-65 votes and accounts | Non-compliant | Right algorithm, wrong parameter set: CNSA lists ML-DSA-87 alone. |
| SLH-DSA-192f (SHA2 and SHAKE) votes, SLH-DSA-SHAKE-192f/192s and SHA2-128s accounts | **FIPS 205, not in CNSA 2.0, accepted by owner** | "Not part of CNSA and is not approved for any use in NSS." Kept as the preferred backup behind ML-DSA-87 because it rests on hash functions alone. |
| FN-DSA-512 accounts | Non-compliant | Not listed, and NSA does not plan to add later NIST standards. |
| Ed25519 votes, secp256k1 accounts | Non-compliant | Classical; CNSA 2.0 has no elliptic-curve signature. |
| TLS transport from `3b0dd9d` on (`SETH_TRANSPORT=tls`) | Compliant algorithms | ML-KEM-1024, an ML-DSA-87 raw public key and TLS_AES_256_GCM_SHA384, and nothing else to fall back to. Two tests hold it: a session negotiates exactly these, and a peer offering X25519 or X25519MLKEM768 is refused. |
| TLS transport before `3b0dd9d` | Non-compliant | The rustls defaults: a hybrid or classical group and an Ed25519 key. Every Harbor cell stamped with an earlier commit ran this. |
| SecretConnection (the default) | Non-compliant | X25519, Ed25519 and ChaCha20-Poly1305. |
| The validator handshake claim over either transport | As the committee's scheme | The claim is signed by the validator's consensus key, so it is ML-DSA-87 when the committee is. The node key under it is still Ed25519. |
| Hashing: vote and block hashes, Merkle roots, addresses | Non-compliant | SHA-256 and Keccak-256 throughout, where CNSA wants SHA-384 or SHA-512. Changing it is a consensus-format change for every hash in the chain, and is not attempted. |
| The root key that certifies hot consensus keys (SLH-DSA-SHA2-256s) | FIPS 205, not in CNSA 2.0 | As SLH-DSA above. |

The only fully listed validator signature is ML-DSA-87; CNSA has no listed
hash-based signature for votes.

LMS was dropped because it is stateful, a single tree runs out after about
19 days at 20 signatures/s (2^25 signatures) **[modelled]**, and it is only
partly CNSA-compliant (listed for firmware and software signing only).

## 7. Swapping schemes

### One signer and verifier, with the scheme named

**Consensus.** `seth_pq::hot::Scheme` is the one place a consensus scheme
is defined: an ID byte (`0x44` ML-DSA-44, `0x65` ML-DSA-65, `0x87`
ML-DSA-87, `0xa1` SLH-DSA-SHA2-192f, `0xa2` SLH-DSA-SHAKE-192f), key and
signature lengths, and `sign` and `verify`. Adding a scheme is adding an arm.
The genesis carries a schedule, `pq_consensus_schedule: [[epoch, scheme]]`,
and every vote, QC and timeout already names its epoch, so its scheme is
that of its epoch and no message format changes. A validator's keys for
every scheduled scheme are committed at genesis under its root key, which
is what "validators use ML-DSA and commit to SLH keys now" needs.

**Accounts.** SIP-5 already does this. Every `PQAuthTx` carries `alg_id`;
the registry holds an allowed-algorithm bitmask and per-algorithm
deprecation heights (`Params::allowed`, `disabled`, `accepts_new`), which
are governance parameters; and a binding lives at a slot derived from the
address alone, so `Binding::words(address, pk, old)` replaces an ML-DSA-87
key with an SLH-DSA one at the same address. ML-DSA-87 is added here as
`alg_id` `0x06`.

### Forward only

`hot::forward_only` checks every schedule when it is installed, at genesis
load and before a node starts: it begins at epoch 0, epochs strictly
increase, and a scheme that was left never appears again. The test
`a_schedule_never_returns_to_a_scheme_it_has_left` rejects
`[(0, mldsa87), (2, slh192f-shake), (4, mldsa87)]`.

This is the lesson of
[sei-chain-break-glass PR 6](https://github.com/sei-protocol/sei-chain-break-glass/pull/6),
where retired Ed25519 keys could endorse a transition that restored them.
What is taken from break-glass, and what is changed:

| Break-glass idea | Here |
|---|---|
| Keys for the next scheme are committed before they are needed | Each validator's key for every scheduled scheme is in the genesis committee, certified by its root key. |
| A transition is endorsed by the validator set | A schedule change must be endorsed under the scheme active at the endorsement's epoch. An endorsement signed with a scheme the schedule has left is invalid, whatever its stake. |
| A cutoff after which the old scheme is not accepted | The switch epoch is the cutoff. It can be brought forward, never moved back, and never removed. |
| Old keys remain in state | Superseded keys retire at the switch: `verify_in` resolves the scheme from the message's epoch, so an old-scheme signature on a new-epoch message does not verify. |

Built and tested: the schedule, the forward-only rule, per-epoch
verification, and the live switch. **Not built:** changing the schedule on a
running chain by a governance transaction. The schedule is fixed at genesis
in this experiment, so the endorsement rule in the second row is a design,
not code.

**Known gap.** Lane block headers and the handshake's validator claim do
not carry an epoch. They are verified with `verify_tagged_near`, which
accepts the scheme of the epoch the node is in, the one before and the one
after. So for one epoch after a switch a lane block signed with the retired
scheme is still accepted. If the switch is made because that scheme is
broken, an attacker who can forge it can forge lane blocks of any validator
for that epoch: the blocks still need a LaneQC of votes under the new
scheme to be ordered, so this is not a safety break, but it lets the
attacker put conflicting blocks in a victim's lane and stall it. The fix is
an epoch field in the lane block header and the claim, which is a wire
change for sei-chain as well.
Immunefi: NOT WITHIN the [policy](https://github.com/sei-protocol/immunefi/tree/main/program).
The deciding exclusion is "All other Giga functionality is out of scope",
which names "The Autobahn multi-proposer consensus protocol"; Seth is also
not a listed asset, and this code is on an experiment branch.

## 8. Erasure-coded lane blocks, and network-wide verify-once

Neither was built. Both are modelled from the measured streams, and both
are recommended against.

### Erasure coding

Erasure coding helps a single proposer that must push one large block to
everyone: it sends each peer a share of size B/k and the peers relay the
shares, so its egress falls from (N-1)·B to about (N/k)·B. Autobahn is not
that shape. Every validator proposes its own lane, so the load is already
even: at a network flow of F bytes a second each validator sends its
F/N share to N-1 peers, about F out, and receives the other lanes, about
F in **[modelled; measured lane proposal bytes are N-1 copies per
transaction at N=6 and N=25]**. No validator is the hot spot that coding
relieves.

With k = f+1 shares needed of N, every validator still has to receive
every block in full, and the relaying multiplies the bytes on the wire by
about N/k, 2.8 at N=25 and 2.9 at N=40 **[modelled]**, in exchange for
tolerating a proposer that sends its block to only some peers. Autobahn
already handles that case another way: a block needs f+1 votes to be
ordered and a validator that lacks it fetches it with `GET_BLOCK`.

So erasure coding would raise each validator's ingress from F to about 3F
and add encoding CPU. At the SLH-DSA sizes, where F is the binding limit,
that is the wrong direction. **Drop.**

### Network-wide verify-once

Today every validator verifies every account signature once (6.0
verifications per signature at N=6 **[measured, pq-scale]**), so the
network spends N verifications on each. The variant: only the validators
that vote for a lane block verify its signatures, and the rest accept a
LaneQC of f+1 votes as proof that at least one honest validator did.

The saving is at most the verification share of validator CPU. For
unbatched SLH-DSA-SHAKE-192f that is 4.0 ms a signature **[measured,
session VM]**, 8 cores per validator at 2,000 tx/s, and non-voters would
shed it. For batched traffic verification is already a few microseconds a
transaction and the saving is nil.

The trust change: today a validator executes only transactions whose
authorization it checked itself, so with more than f faulty validators the
chain can fork or halt but an honest validator never applies a forged
transfer. Under verify-once f+1 colluding voters can have every other
validator execute a transaction nobody signed. The assumption moves from
"safety needs at most f faults" to "no theft needs at most f faults", and
an honest validator loses the ability to detect it. A follower already
runs under this assumption; a validator should not. **Drop**, and spend the
effort on batching, which removes the same cost without the change.
Immunefi: NOT WITHIN the [policy](https://github.com/sei-protocol/immunefi/tree/main/program);
this is a design that is not built, and Autobahn is excluded by "All other
Giga functionality is out of scope".

## 9. ML-DSA-87 against SLH-DSA-192f, side by side

Consensus rows: 2,000 tx/s noop, CNSA-profile TLS, per-tick batching
unless said, p50 / p99 finality in ms and roads per 60 s out of 300. All
**[measured]** unless tagged.

| | ML-DSA-87 | SLH-DSA-SHA2-192f | SLH-DSA-SHAKE-192f |
|---|---|---|---|
| Signature bytes | 4,627 | 35,664 | 35,664 |
| Public key bytes | 2,592 | 48 | 48 |
| Sign, in a validator | 0.22 ms | 14.7 to 16.7 ms | 63 to 64 ms |
| Verify, in a validator | 0.08 ms | 0.89 to 1.0 ms | 4.9 ms |
| Share of the 50 ms tick spent signing, per tick | 0.4% | 29 to 33% | 127% |
| N=6 finality, roads | 317 / 492, 300 | 351 / 518, 300 | 3,000 to 5,000 / 5,100 to 7,300, 65 to 79 |
| N=25 finality, roads | 306 / 456, 300 | 384 / 532, 300 | 7,200 / 9,800, 50 |
| N=40 finality, roads | 304 / 431, 300 | 487 / 648, 296 to 297 | 13,400 / 19,200, 31 |
| N=6 MB/s per validator, cores of 192 | 7.5, 3.2 | 23.4, 6.0 | 12.6, 9.7 |
| N=25 MB/s per validator, cores of 800 | 25.1, 19.2 | 149.4, 48.4 | 50.2, 72.3 |
| N=40 MB/s per validator, cores of 1,280 | 49.2, 40.3 | 317, 116 | 83.0, 152 |
| Per-vote signing instead, N=25 | 227 / 453, 300 | 794 / 1,123, 186 | 19,700 / 23,900, 16 |
| Per-vote signing instead, N=40 | 251 / 476, 300 | 1,335 to 1,486 / 2,320 to 2,680, 135 to 143; one of two runs stalled | not run |
| Throughput carried as committee, N=25 | 99,642 of 100,000 tx/s (ML-DSA-87 accounts) | 63,426 of 64,000 (ML-DSA-44 accounts), highest run | not run |
| Throughput carried as committee, N=40 | 99,125 of 100,000 tx/s, p99 617 ms | 31,637 of 32,000 (SLH-192f accounts), 264 roads | not run |
| As accounts, N=25, 98% makers | 99,642 of 100,000 tx/s | accounts used SHAKE | about 48,000 tx/s |
| Live switch from ML-DSA-87 | - | seamless at N=6, 25, 40 | completes, then runs at the SHAKE pace |
| State safety | stateless; a crash, a restore or two machines with one key risk only ordinary double-signing | same | same |
| CNSA 2.0 | compliant | FIPS 205, not in CNSA 2.0, accepted by owner | FIPS 205, not in CNSA 2.0, accepted by owner |
| What breaks it | module lattices (MLWE/MSIS) | second-preimage resistance of SHA-2 | of SHAKE256 |
| Implementation here | aws-lc-rs for the committee and TLS (AWS-LC, FIPS-validated lineage); libcrux-ml-dsa and `fips204` for accounts | RustCrypto `slh-dsa`, unaudited | same crate; 4.3 times slower than SHA2 |

Reading it: ML-DSA-87 is the primary on every row. SLH-DSA-SHA2-192f is a
workable backup with per-tick batching: it holds the tick, switches live,
and costs six times the wire (317 against 49 MB/s per validator at N=40)
and 0.2 s of finality at N=40. SLH-DSA-SHAKE-192f is not workable until
its signer is about three times faster. If SHAKE is wanted for the
committee, that is a library task (the PQ channel quotes 23 ms for gmsm),
to be measured before it is chosen.

## 10. Recommendations, ranked

### Land on Seth

1. **Per-tick Merkle-root vote batching for SLH-DSA committees**, off for
   ML-DSA. It is the difference between 62% and 100% of road pace at N=25,
   and between 45% (or a stall) and 99% at N=40.
2. **The forward-only scheme schedule with scheme IDs**
   (`pq_consensus_schedule`), after lane headers and the handshake claim
   carry their epoch (section 7).
3. **ML-DSA-87 accounts and committee as the default post-quantum pair.**
4. **TLS on two sockets behind `SETH_TRANSPORT=tls`**, with the pairing fix.
   It saves 78 to 82% of bytes for ed25519 committees and 15 to 36% of CPU
   for post-quantum ones. I will describe it and ask before opening a PR.
5. **Stop forwarding AppQCs a peer already has.** Not built; it is half of
   the SLH-DSA committee's bytes.

### Put in a SIP or specs change

1. **SIP-5: same-sender `PQBatchTx`.** It alone makes hash-based accounts
   scale: SLH-DSA-128s reaches 100,000 tx/s at 25 transactions per
   signature and stops below 32,000 at 4.2.
2. **SIP-5: SLH-DSA-SHAKE-192f (0x04) and 192s (0x05) and ML-DSA-87 (0x06) as `alg_id`s**, with
   the transaction gas cap stated against batch size: a 192f batch of
   contract calls exceeded the 16,777,216 cap.
3. **Consensus scheme set per epoch, forward only**, with committed backup
   keys and endorsements valid only under the active scheme and cutoff
   (section 7).
4. **Transport version in the peer handshake**, so SecretConnection and TLS
   peers coexist; the CNSA profile as the TLS profile.
5. **Lane votes to the lane owner** for ed25519 committees only: 77% fewer
   bytes and 53% fewer cores at N=25 over SecretConnection, 49% and 65%
   at N=40 over TLS, for one more hop.

### Drop

1. **Erasure-coded lane blocks**: more bytes, not fewer, when every
   validator needs every block (section 8) **[modelled]**.
2. **Network-wide verify-once**: it would lift the SLH-DSA-192f account
   limit, at the price of validators executing transactions whose
   signatures only f+1 others checked (section 8).
3. **Per-vote SLH-DSA signing.**
4. **SLH-DSA-SHAKE-192f for the committee** with the present signer.
5. **SLH-DSA-192s for flow**: 1.72 s per signature.
6. **LMS/HSS** (section 6).
7. **Per-tick batching for ML-DSA committees**: 80 to 100 ms slower for
   nothing.

## 11. Not run, and limits

- N=50 was never measured: the account's EC2 vCPU quota left its pods
  unscheduled, and the owner then set 40 validators as the maximum.
- The N=40 cells ran 60 s steps and one repetition each.
- Erasure coding and network-wide verify-once are modelled, not built.
- SLH-DSA-192f ERC20 and CLOB; SLH-DSA-192s on Harbor; unbatched cells at
  N=40; SecretConnection cells at N=40.
- The limiter of SLH-DSA-192f accounts at 64,000 tx/s, the per-vote
  SLH-DSA stall in one of two runs at N=40, and the 47 ms p50 rise of ed25519 over TLS are
  not root-caused.
- Scheme registration and disabling by governance transaction is designed
  (section 7), not built: the schedule is genesis configuration here.
- QCs sharing one root signature per signer, and AppQC de-duplication, are
  not built.
- `cargo fmt`, `cargo clippy --workspace --all-targets --all-features -D
  warnings` and the fuzz metadata check pass. `cargo test --workspace`
  passes except `seth-conformance --test vectors`, which needs a specs
  checkout (`SPECS_DIR`) this machine lacks.

## 12. Appendix: every step

Generated by `python3 pq-transport/tables.py` from `pq-transport/raw/harbor/`
(`pqt` is the N=6 network, `pq25` N=25, `pq40` N=40). All **[measured]**.
Steps that do not count: the first step of
`n25-cons-slh192f-sha2-tls`, `n25-batch-tick-mldsa65-tls`,
`n25-batch-tick-slh192f-sha2-tls-load` and `n25-ed25519-votes-owner-tls`,
all of `n25-batch-off-slh192f-sha2-tls` and
`n25-cnsa-slh192f-b98-slhcons-noop` (two-socket start-up, section 3);
the first step of `n6-batch-off-mldsa44-tls`,
`n40-batch-off-mldsa87-tls` and
`n40-switch-mldsa87-slh192f-sha2-batch-tls` (load began before the
network was ready); the first step of `n25-cnsa-mldsa87acct-b98-clob`
(load began before SIP-5 registration opened); the 64,000 tx/s step of
`n25-tls-slh192f-b98-noop` (load generator ordering, section 5). Node logs
of the stalled cells are under `raw/harbor/logs/`.

| cell | commit | N | accounts | committee | workload | settings | offered tx/s | included tx/s | p50 ms | p99 ms | AppHash agrees | follower keeps up | roads | written B/tx | MB/s per validator (mean) | validator cores (all) | committee sign ms | signs/s per validator | committee verify ms | tx per signature | refused |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| n25-batch-off-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,992 | 220 | 350 | yes | yes | 300 | 325,334 | 25.9 | 21.6 | 0.21 | 58.4 | 0.08 | 1.0 | 0 |
| n25-batch-off-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,994 | 227 | 453 | yes | yes | 300 | 320,341 | 25.5 | 21.8 | 0.21 | 58.4 | 0.08 | 1.0 | 0 |
| n25-batch-off-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,993 | 233 | 486 | yes | yes | 300 | 320,289 | 25.5 | 21.7 | 0.21 | 58.3 | 0.08 | 1.0 | 0 |
| n25-batch-off-slh192f-sha2-tls-2 | 14c4615 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,977 | 798 | 1,121 | yes | yes | 185 | 1,397,599 | 110.5 | 67.6 | 14.86 | 48.2 | 0.89 | 1.0 | 0 |
| n25-batch-off-slh192f-sha2-tls-2 | 14c4615 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,979 | 790 | 1,125 | yes | yes | 187 | 1,408,085 | 111.5 | 68.0 | 14.86 | 48.2 | 0.89 | 1.0 | 0 |
| n25-batch-off-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 25 | 651 | 871 | yes | yes | 4 | 15,363,500 | 15.5 | 6.3 | 14.81 | 3.9 | 0.87 | 1.0 | 178 |
| n25-batch-off-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 139 | 4,027 | 6,432 | yes | yes | 1 | 3,549,478 | 19.8 | 8.1 | 15.08 | 3.4 | 0.88 | 1.0 | 0 |
| n25-batch-off-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 0 | - | - | yes | yes | 18 | - | 24.9 | 15.7 | 15.41 | 5.1 | 0.89 | 1.0 | 0 |
| n25-batch-off-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,346 | 20,062 | 25,342 | yes | yes | 15 | 555,804 | 29.9 | 68.1 | 63.21 | 13.1 | 4.99 | 1.0 | 0 |
| n25-batch-off-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,349 | 19,793 | 24,536 | yes | yes | 17 | 556,457 | 30.0 | 69.3 | 63.20 | 13.0 | 4.96 | 1.0 | 0 |
| n25-batch-off-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,304 | 19,231 | 21,841 | yes | yes | 16 | 569,744 | 29.7 | 68.3 | 63.18 | 12.9 | 4.98 | 1.0 | 0 |
| n25-batch-tick-mldsa65-tls | 4075204 | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 14 | 427 | 1,199 | yes | NO | 14 | 3,032,383 | 1.7 | 1.6 | 0.18 | 1.7 | 0.05 | 1.0 | 0 |
| n25-batch-tick-mldsa65-tls | 4075204 | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,988 | 392 | 16,129 | yes | yes | 248 | 323,068 | 25.7 | 25.8 | 0.18 | 17.8 | 0.06 | 1.0 | 0 |
| n25-batch-tick-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,990 | 307 | 1,692 | yes | yes | 310 | 318,886 | 25.4 | 19.2 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n25-batch-tick-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,990 | 307 | 456 | yes | yes | 300 | 315,686 | 25.1 | 19.3 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n25-batch-tick-mldsa87-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,991 | 304 | 456 | yes | yes | 300 | 315,487 | 25.1 | 19.2 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n25-batch-tick-slh192f-sha2-secret | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,988 | 409 | 582 | yes | yes | 303 | 1,955,495 | 155.5 | 75.3 | 14.99 | 20.2 | 0.88 | 1.0 | 0 |
| n25-batch-tick-slh192f-sha2-secret | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,986 | 404 | 579 | yes | yes | 300 | 1,947,468 | 154.7 | 75.9 | 14.89 | 20.2 | 0.91 | 1.0 | 0 |
| n25-batch-tick-slh192f-sha2-tls-load | 4075204 | 25 | mldsa44 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 7,028 | 464 | 3,582 | yes | yes | 300 | 505,130 | 142.0 | 49.8 | 14.70 | 20.3 | 0.86 | 25.0 | 535,325 |
| n25-batch-tick-slh192f-sha2-tls-load | 4075204 | 25 | mldsa44 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,702 | 483 | 601 | yes | yes | 299 | 116,377 | 147.6 | 87.7 | 14.82 | 20.2 | 0.88 | 25.2 | 0 |
| n25-batch-tick-slh192f-sha2-tls-load | 4075204 | 25 | mldsa44 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,426 | 504 | 705 | yes | yes | 299 | 61,031 | 154.8 | 138.3 | 14.95 | 20.2 | 0.90 | 25.2 | 0 |
| n25-batch-tick-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,983 | 403 | 3,509 | yes | yes | 303 | 1,990,747 | 157.9 | 48.9 | 14.84 | 20.5 | 0.86 | 1.0 | 0 |
| n25-batch-tick-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,988 | 382 | 532 | yes | yes | 300 | 1,877,665 | 149.3 | 48.4 | 14.71 | 20.2 | 0.89 | 1.0 | 0 |
| n25-batch-tick-slh192f-sha2-tls | 4075204 | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,986 | 386 | 532 | yes | yes | 300 | 1,880,564 | 149.4 | 48.4 | 14.64 | 20.2 | 0.90 | 1.0 | 0 |
| n25-batch-tick-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,742 | 7,251 | 10,221 | yes | yes | 49 | 722,594 | 50.3 | 72.0 | 63.56 | 12.7 | 4.93 | 1.0 | 0 |
| n25-batch-tick-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,777 | 7,019 | 8,748 | yes | yes | 51 | 704,832 | 50.1 | 73.3 | 63.52 | 12.8 | 4.96 | 1.0 | 0 |
| n25-batch-tick-slh192f-shake-tls | 4075204 | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,745 | 7,435 | 10,499 | yes | yes | 50 | 719,270 | 50.2 | 71.7 | 63.53 | 12.6 | 4.91 | 1.0 | 0 |
| n25-cnsa-mldsa87acct-b98-clob | 852c000 | 25 | mldsa87 98% makers | mldsa87 | clob | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 27,245 | 449 | 644 | yes | yes | 300 | 25,602 | 27.9 | 167.5 | 0.23 | 20.6 | 0.09 | 25.2 | 269,067 |
| n25-cnsa-mldsa87acct-b98-clob | 852c000 | 25 | mldsa87 98% makers | mldsa87 | clob | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 50,440 | 589 | 1,023 | yes | yes | 298 | 17,989 | 36.3 | 314.2 | 0.25 | 20.5 | 0.10 | 25.2 | 777,780 |
| n25-cnsa-mldsa87acct-b98-erc20 | 852c000 | 25 | mldsa87 98% makers | mldsa87 | erc20 | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,720 | 407 | 586 | yes | yes | 299 | 23,875 | 30.3 | 105.6 | 0.22 | 20.7 | 0.08 | 25.2 | 0 |
| n25-cnsa-mldsa87acct-b98-erc20 | 852c000 | 25 | mldsa87 98% makers | mldsa87 | erc20 | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,424 | 475 | 717 | yes | yes | 300 | 16,208 | 41.1 | 197.1 | 0.23 | 20.4 | 0.09 | 25.2 | 0 |
| n25-cnsa-slh128s-b98-noop | 14c4615 | 25 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,806 | 393 | 539 | yes | yes | 300 | 25,274 | 32.2 | 75.6 | 0.22 | 20.6 | 0.08 | 25.2 | 0 |
| n25-cnsa-slh128s-b98-noop | 14c4615 | 25 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,488 | 437 | 619 | yes | yes | 299 | 17,686 | 44.9 | 140.6 | 0.23 | 20.5 | 0.09 | 25.2 | 0 |
| n25-cnsa-slh128s-b98-noop | 14c4615 | 25 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,319 | 512 | 679 | yes | yes | 300 | 14,815 | 58.9 | 216.0 | 0.24 | 20.3 | 0.09 | 25.3 | 0 |
| n25-cnsa-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 16,000 | 15,929 | 428 | 670 | yes | yes | 600 | 67,946 | 43.3 | 148.2 | 0.23 | 20.5 | 0.09 | 25.0 | 0 |
| n25-cnsa-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 32,000 | 31,855 | 535 | 841 | yes | yes | 599 | 52,947 | 67.5 | 292.0 | 0.26 | 20.4 | 0.10 | 25.2 | 0 |
| n25-cnsa-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 48,000 | 47,045 | 677 | 1,068 | yes | yes | 598 | 48,399 | 91.1 | 466.7 | 0.29 | 20.7 | 0.11 | 25.1 | 75,660 |
| n25-cnsa-slh192f-b98-noop | 852c000 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,947 | 444 | 612 | yes | yes | 600 | 68,043 | 43.4 | 140.0 | 0.23 | 20.4 | 0.09 | 25.0 | 0 |
| n25-cnsa-slh192f-b98-noop | 852c000 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,880 | 541 | 804 | yes | yes | 600 | 52,934 | 67.5 | 278.5 | 0.26 | 20.4 | 0.10 | 25.2 | 0 |
| n25-cnsa-slh192f-b98-noop | 852c000 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 20,460 | 585 | 1,882 | yes | yes | 599 | 98,660 | 80.7 | 346.4 | 0.27 | 20.5 | 0.10 | 25.2 | 5,212,334 |
| n25-cnsa-slh192f-b98-slhcons-noop | 852c000 | 25 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 375 | 540 | 12,563 | yes | yes | 21 | 973,766 | 14.6 | 9.1 | 14.99 | 1.9 | 0.87 | 25.0 | 1,828,239 |
| n25-cnsa-slh192f-b98-slhcons-noop | 852c000 | 25 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 1,160 | 27,929 | 64,850 | yes | yes | 471 | 3,849,668 | 178.6 | 255.0 | 15.99 | 18.2 | 1.01 | 25.2 | 3,700,480 |
| n25-cons-mldsa44-tls | dbf056d | 25 | mldsa44 | mldsa44 | noop | TRANSPORT=tls | 2,000 | 1,988 | 244 | 487 | yes | yes | 300 | 207,847 | 16.5 | 18.6 | 0.11 | 58.0 | 0.03 | 1.0 | 0 |
| n25-cons-mldsa44-tls | dbf056d | 25 | mldsa44 | mldsa44 | noop | TRANSPORT=tls | 2,000 | 1,992 | 272 | 493 | yes | yes | 300 | 206,581 | 16.5 | 18.7 | 0.11 | 58.1 | 0.03 | 1.0 | 0 |
| n25-cons-mldsa65-secret | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=secret | 2,000 | 1,990 | 221 | 344 | yes | yes | 300 | 287,866 | 22.9 | 23.6 | 0.17 | 57.7 | 0.05 | 1.0 | 0 |
| n25-cons-mldsa65-secret | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=secret | 2,000 | 1,994 | 234 | 467 | yes | yes | 300 | 287,833 | 23.0 | 23.8 | 0.17 | 57.9 | 0.05 | 1.0 | 0 |
| n25-cons-mldsa65-tls | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls | 2,000 | 1,995 | 232 | 469 | yes | yes | 300 | 254,799 | 20.3 | 20.0 | 0.17 | 57.9 | 0.05 | 1.0 | 0 |
| n25-cons-mldsa65-tls | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls | 2,000 | 1,995 | 240 | 491 | yes | yes | 300 | 252,169 | 20.1 | 20.0 | 0.17 | 58.0 | 0.05 | 1.0 | 0 |
| n25-cons-slh192f-sha2-tls | dbf056d | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls | 2,000 | 96 | 2,346 | 3,237 | yes | NO | 18 | 5,094,768 | 19.6 | 8.7 | 14.71 | 5.5 | 0.87 | 1.0 | 0 |
| n25-cons-slh192f-sha2-tls | dbf056d | 25 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls | 2,000 | 1,974 | 813 | 8,101 | yes | yes | 164 | 1,422,828 | 112.3 | 71.8 | 14.83 | 44.3 | 0.89 | 1.0 | 0 |
| n25-cons-slh192f-shake-secret | dbf056d | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=secret | 2,000 | 1,320 | 20,139 | 25,138 | yes | yes | 15 | 574,955 | 30.3 | 71.9 | 62.94 | 13.0 | 4.93 | 1.0 | 0 |
| n25-cons-slh192f-shake-secret | dbf056d | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=secret | 2,000 | 1,296 | 21,089 | 26,306 | yes | yes | 16 | 582,611 | 30.2 | 72.8 | 63.05 | 12.9 | 4.89 | 1.0 | 0 |
| n25-cons-slh192f-shake-tls | dbf056d | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls | 2,000 | 1,323 | 18,883 | 24,996 | yes | yes | 16 | 562,140 | 29.8 | 66.3 | 62.87 | 13.0 | 4.88 | 1.0 | 308 |
| n25-cons-slh192f-shake-tls | dbf056d | 25 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls | 2,000 | 1,310 | 18,887 | 23,495 | yes | yes | 15 | 568,590 | 29.8 | 68.1 | 62.82 | 13.1 | 4.93 | 1.0 | 0 |
| n25-ed25519-votes-all-secret | dbf056d | 25 | classical | classical | noop | TRANSPORT=secret LANE_VOTES=all | 5,000 | 4,979 | 213 | 452 | yes | yes | 322 | 141,206 | 28.1 | 56.8 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-all-secret | dbf056d | 25 | classical | classical | noop | TRANSPORT=secret LANE_VOTES=all | 20,000 | 19,919 | 240 | 491 | yes | yes | 316 | 37,857 | 30.2 | 80.4 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-all-tls | 852c000 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=all | 5,000 | 4,980 | 260 | 475 | yes | yes | 301 | 25,082 | 5.0 | 55.1 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-all-tls | 852c000 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=all | 20,000 | 19,867 | 312 | 521 | yes | yes | 300 | 8,412 | 6.7 | 78.1 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-secret | dbf056d | 25 | classical | classical | noop | TRANSPORT=secret LANE_VOTES=owner | 5,000 | 4,973 | 288 | 477 | yes | yes | 301 | 32,490 | 6.5 | 26.6 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-secret | dbf056d | 25 | classical | classical | noop | TRANSPORT=secret LANE_VOTES=owner | 20,000 | 19,889 | 320 | 521 | yes | yes | 300 | 10,266 | 8.2 | 48.0 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-tls-2 | 14c4615 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 5,000 | 4,984 | 267 | 470 | yes | yes | 301 | 13,901 | 2.8 | 26.1 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-tls-2 | 14c4615 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 20,000 | 19,932 | 311 | 513 | yes | yes | 300 | 5,593 | 4.5 | 46.8 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-tls | 852c000 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 5,000 | 202 | 261 | 455 | yes | yes | 14 | 20,675 | 0.2 | 2.2 | - | 0.0 | - | 1.0 | 0 |
| n25-ed25519-votes-owner-tls | 852c000 | 25 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 20,000 | 19,897 | 305 | 1,891 | yes | yes | 301 | 6,294 | 5.0 | 51.8 | - | 0.0 | - | 1.0 | 0 |
| n25-hashonly-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 16,000 | 15,941 | 520 | 706 | yes | yes | 600 | 255,634 | 163.0 | 180.5 | 15.59 | 20.2 | 0.93 | 25.0 | 0 |
| n25-hashonly-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 32,000 | 31,852 | 625 | 857 | yes | yes | 600 | 149,043 | 189.9 | 332.3 | 16.48 | 20.2 | 0.99 | 25.2 | 0 |
| n25-hashonly-slh192f-b98-noop-r20 | 14c4615 | 25 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 64,000 | 12,256 | 654 | 1,952 | yes | yes | 600 | 402,889 | 197.5 | 356.6 | 16.75 | 20.1 | 1.00 | 25.2 | 6,202,513 |
| n25-switch-mldsa65-slh192f-shake-tls | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,988 | 234 | 444 | yes | yes | 300 | 257,464 | 20.5 | 20.0 | 0.17 | 58.3 | 0.05 | 1.0 | 0 |
| n25-switch-mldsa65-slh192f-shake-tls | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,743 | 232 | 452 | yes | yes | 264 | 279,846 | 19.5 | 23.7 | 2.30 | 52.9 | 0.14 | 1.0 | 0 |
| n25-switch-mldsa65-slh192f-shake-tls | dbf056d | 25 | mldsa44 | mldsa65 | noop | TRANSPORT=tls --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,355 | 18,822 | 22,497 | yes | yes | 16 | 557,315 | 30.2 | 67.7 | 62.76 | 13.1 | 4.88 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,990 | 295 | 431 | yes | yes | 300 | 318,065 | 25.3 | 19.1 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,989 | 308 | 491 | yes | yes | 300 | 505,102 | 40.2 | 22.7 | 1.99 | 20.7 | 0.18 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,986 | 397 | 546 | yes | yes | 300 | 1,880,321 | 149.4 | 48.3 | 14.72 | 20.2 | 0.88 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,988 | 385 | 540 | yes | yes | 300 | 1,880,436 | 149.5 | 48.7 | 14.66 | 20.2 | 0.91 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-pervote-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,993 | 278 | 495 | yes | yes | 300 | 321,517 | 25.6 | 21.6 | 0.21 | 57.7 | 0.08 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-pervote-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,970 | 314 | 927 | yes | yes | 287 | 465,876 | 36.7 | 27.6 | 1.83 | 56.5 | 0.17 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-pervote-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,977 | 790 | 1,091 | yes | yes | 189 | 1,410,105 | 111.5 | 67.8 | 14.97 | 48.0 | 0.89 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-sha2-pervote-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,971 | 796 | 1,120 | yes | yes | 187 | 1,402,233 | 110.5 | 68.1 | 14.98 | 48.1 | 0.89 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-shake-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,992 | 295 | 444 | yes | yes | 300 | 318,819 | 25.4 | 19.1 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-shake-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,803 | 309 | 6,201 | yes | yes | 266 | 380,859 | 27.5 | 25.5 | 5.61 | 19.7 | 0.48 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-shake-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,749 | 7,094 | 9,356 | yes | yes | 51 | 720,372 | 50.4 | 72.5 | 63.44 | 12.7 | 4.93 | 1.0 | 0 |
| n25-switch-mldsa87-slh192f-shake-batch-tls | 4075204 | 25 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,752 | 6,871 | 9,222 | yes | yes | 52 | 729,494 | 51.1 | 73.5 | 63.40 | 12.8 | 4.95 | 1.0 | 0 |
| n25-tls-mldsa87acct-b98-noop | 4075204 | 25 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,882 | 373 | 541 | yes | yes | 600 | 21,949 | 28.0 | 64.4 | 0.21 | 20.7 | 0.08 | 25.2 | 0 |
| n25-tls-mldsa87acct-b98-noop | 4075204 | 25 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,803 | 414 | 639 | yes | yes | 600 | 14,377 | 36.7 | 119.5 | 0.22 | 20.6 | 0.09 | 25.2 | 0 |
| n25-tls-mldsa87acct-b98-noop | 4075204 | 25 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,642 | 473 | 652 | yes | yes | 600 | 11,575 | 46.1 | 179.7 | 0.23 | 20.5 | 0.09 | 25.3 | 0 |
| n25-tls-mldsa87acct-unbatched-noop | 4075204 | 25 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 4,000 | 3,986 | 309 | 428 | yes | yes | 599 | 244,520 | 39.0 | 39.6 | 0.22 | 20.6 | 0.08 | 1.0 | 0 |
| n25-tls-mldsa87acct-unbatched-noop | 4075204 | 25 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 8,000 | 7,980 | 340 | 486 | yes | yes | 600 | 181,130 | 57.8 | 67.6 | 0.22 | 20.5 | 0.09 | 1.0 | 0 |
| n25-tls-mldsa87acct-unbatched-noop | 4075204 | 25 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,940 | 390 | 523 | yes | yes | 600 | 149,720 | 95.5 | 122.6 | 0.23 | 20.3 | 0.09 | 1.0 | 0 |
| n25-tls-slh192f-b98-noop | 4075204 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,940 | 454 | 632 | yes | yes | 600 | 68,247 | 43.5 | 141.1 | 0.23 | 20.4 | 0.09 | 25.0 | 0 |
| n25-tls-slh192f-b98-noop | 4075204 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,643 | 513 | 668 | yes | yes | 600 | 53,199 | 67.3 | 273.5 | 0.26 | 20.3 | 0.10 | 25.2 | 29,768 |
| n25-tls-slh192f-b98-noop | 4075204 | 25 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 10,467 | 548 | 998 | yes | yes | 599 | 174,391 | 73.0 | 286.5 | 0.26 | 20.3 | 0.10 | 25.2 | 6,419,546 |
| n25-tls-slh192f-unbatched-noop | 4075204 | 25 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 500 | 499 | 353 | 508 | yes | yes | 600 | 1,861,287 | 37.1 | 91.6 | 0.23 | 20.4 | 0.09 | 1.0 | 0 |
| n25-tls-slh192f-unbatched-noop | 4075204 | 25 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 1,000 | 996 | 412 | 574 | yes | yes | 600 | 1,396,898 | 55.7 | 173.8 | 0.24 | 20.3 | 0.09 | 1.0 | 0 |
| n25-tls-slh192f-unbatched-noop | 4075204 | 25 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,990 | 534 | 755 | yes | yes | 599 | 1,144,610 | 91.1 | 359.3 | 0.28 | 20.6 | 0.10 | 1.0 | 0 |
| n40-batch-off-mldsa87-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,711 | 250 | 524 | yes | yes | 300 | 1,137,223 | 48.6 | 43.4 | 0.21 | 54.7 | 0.08 | 1.0 | 411 |
| n40-batch-off-mldsa87-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,987 | 251 | 476 | yes | yes | 300 | 1,009,767 | 50.2 | 47.0 | 0.21 | 58.1 | 0.08 | 1.0 | 0 |
| n40-batch-off-slh192f-sha2-tls-r2 | f418a42 | 40 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,915 | 1,335 | 2,320 | yes | yes | 143 | 4,137,470 | 198.1 | 137.5 | 14.93 | 43.7 | 0.92 | 1.0 | 189 |
| n40-batch-off-slh192f-sha2-tls-r2 | f418a42 | 40 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,961 | 1,486 | 2,680 | yes | yes | 135 | 3,916,469 | 192.0 | 137.6 | 14.92 | 43.8 | 0.92 | 1.0 | 0 |
| n40-batch-off-slh192f-sha2-tls | f418a42 | 40 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 29 | 1,239 | 3,002 | yes | yes | 4 | 47,012,689 | 33.6 | 13.6 | 14.75 | 3.1 | 0.89 | 1.0 | 902 |
| n40-batch-off-slh192f-sha2-tls | f418a42 | 40 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 0 | - | - | yes | yes | 0 | - | 25.5 | 8.1 | 15.34 | 2.0 | 0.84 | 1.0 | 0 |
| n40-batch-tick-mldsa87-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,987 | 304 | 429 | yes | yes | 300 | 991,095 | 49.2 | 40.3 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n40-batch-tick-mldsa87-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,987 | 304 | 432 | yes | yes | 300 | 991,430 | 49.2 | 40.4 | 0.21 | 20.8 | 0.08 | 1.0 | 0 |
| n40-cnsa-mldsa87acct-b98-noop | f418a42 | 40 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,760 | 375 | 543 | yes | yes | 300 | 65,224 | 51.8 | 113.5 | 0.22 | 20.7 | 0.08 | 25.2 | 0 |
| n40-cnsa-mldsa87acct-b98-noop | f418a42 | 40 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,533 | 413 | 520 | yes | yes | 300 | 38,239 | 60.7 | 197.4 | 0.22 | 20.7 | 0.08 | 25.2 | 0 |
| n40-cnsa-mldsa87acct-b98-noop | f418a42 | 40 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,125 | 486 | 617 | yes | yes | 299 | 28,408 | 70.4 | 303.7 | 0.23 | 20.5 | 0.09 | 25.3 | 0 |
| n40-cnsa-slh128s-b98-noop | f418a42 | 40 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,782 | 406 | 548 | yes | yes | 300 | 70,372 | 55.9 | 130.3 | 0.22 | 20.8 | 0.08 | 25.2 | 0 |
| n40-cnsa-slh128s-b98-noop | f418a42 | 40 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,469 | 442 | 632 | yes | yes | 300 | 43,434 | 68.9 | 235.0 | 0.23 | 20.6 | 0.09 | 25.2 | 0 |
| n40-cnsa-slh128s-b98-noop | f418a42 | 40 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,062 | 509 | 760 | yes | yes | 299 | 33,549 | 83.1 | 357.9 | 0.24 | 20.4 | 0.09 | 25.3 | 0 |
| n40-ed25519-votes-all-tls | f418a42 | 40 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=all | 5,000 | 4,959 | 284 | 499 | yes | yes | 300 | 94,483 | 11.7 | 190.1 | - | 0.0 | - | 1.0 | 0 |
| n40-ed25519-votes-all-tls | f418a42 | 40 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=all | 20,000 | 19,942 | 241 | 448 | yes | yes | 300 | 27,013 | 13.5 | 234.1 | - | 0.0 | - | 1.0 | 0 |
| n40-ed25519-votes-owner-tls | f418a42 | 40 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 5,000 | 4,983 | 236 | 476 | yes | yes | 314 | 48,100 | 6.0 | 65.6 | - | 0.0 | - | 1.0 | 0 |
| n40-ed25519-votes-owner-tls | f418a42 | 40 | classical | classical | noop | TRANSPORT=tls LANE_VOTES=owner | 20,000 | 19,873 | 290 | 531 | yes | yes | 302 | 15,046 | 7.5 | 99.2 | - | 0.0 | - | 1.0 | 0 |
| n40-hashonly-slh192f-b98-noop | f418a42 | 40 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 16,000 | 15,833 | 613 | 784 | yes | yes | 286 | 805,852 | 319.0 | 324.1 | 15.85 | 20.1 | 0.93 | 25.0 | 0 |
| n40-hashonly-slh192f-b98-noop | f418a42 | 40 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick RECOVER_THREADS=20 | 32,000 | 31,637 | 763 | 1,038 | yes | yes | 264 | 418,089 | 330.7 | 574.9 | 16.74 | 20.0 | 1.00 | 25.2 | 0 |
| n40-switch-mldsa87-slh192f-sha2-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,634 | 307 | 450 | yes | yes | 300 | 1,165,235 | 47.6 | 36.8 | 0.21 | 20.9 | 0.08 | 1.0 | 1,279 |
| n40-switch-mldsa87-slh192f-sha2-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,985 | 322 | 583 | yes | yes | 298 | 1,612,584 | 80.0 | 49.3 | 1.97 | 20.8 | 0.18 | 1.0 | 0 |
| n40-switch-mldsa87-slh192f-sha2-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,983 | 490 | 667 | yes | yes | 296 | 6,372,919 | 316.0 | 115.3 | 15.13 | 20.1 | 0.89 | 1.0 | 0 |
| n40-switch-mldsa87-slh192f-sha2-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,985 | 483 | 629 | yes | yes | 297 | 6,419,811 | 318.5 | 116.7 | 15.13 | 20.1 | 0.89 | 1.0 | 0 |
| n40-switch-mldsa87-slh192f-shake-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,930 | 300 | 433 | yes | yes | 301 | 1,015,101 | 49.0 | 39.6 | 0.21 | 20.9 | 0.08 | 1.0 | 145 |
| n40-switch-mldsa87-slh192f-shake-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,837 | 316 | 9,934 | yes | yes | 264 | 1,179,286 | 54.2 | 58.0 | 7.15 | 18.8 | 0.62 | 1.0 | 0 |
| n40-switch-mldsa87-slh192f-shake-batch-tls | f418a42 | 40 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,569 | 13,401 | 19,202 | yes | yes | 31 | 2,116,694 | 83.0 | 152.0 | 63.72 | 11.8 | 5.21 | 1.0 | 0 |
| n6-batch-off-mldsa44-tls | 852c000 | 6 | mldsa44 | mldsa44 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 0 | - | - | yes | yes | 293 | - | 0.7 | 1.0 | 0.11 | 16.1 | 0.04 | 1.0 | 2,655 |
| n6-batch-off-mldsa44-tls | 852c000 | 6 | mldsa44 | mldsa44 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,994 | 204 | 326 | yes | yes | 300 | 19,141 | 6.4 | 3.2 | 0.11 | 56.6 | 0.04 | 1.0 | 0 |
| n6-batch-off-mldsa65-tls | 852c000 | 6 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,992 | 213 | 343 | yes | yes | 301 | 20,534 | 6.8 | 3.2 | 0.18 | 56.2 | 0.05 | 1.0 | 0 |
| n6-batch-off-mldsa65-tls | 852c000 | 6 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,995 | 211 | 341 | yes | yes | 300 | 20,480 | 6.8 | 3.3 | 0.17 | 56.2 | 0.05 | 1.0 | 0 |
| n6-batch-off-mldsa87-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,989 | 202 | 317 | yes | yes | 301 | 22,624 | 7.5 | 3.3 | 0.21 | 56.8 | 0.08 | 1.0 | 0 |
| n6-batch-off-mldsa87-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,994 | 202 | 317 | yes | yes | 300 | 22,552 | 7.5 | 3.3 | 0.21 | 56.7 | 0.08 | 1.0 | 0 |
| n6-batch-off-slh192f-sha2-tls | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,985 | 516 | 755 | yes | yes | 264 | 67,850 | 22.4 | 9.7 | 15.03 | 53.0 | 0.85 | 1.0 | 0 |
| n6-batch-off-slh192f-sha2-tls | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,981 | 514 | 706 | yes | yes | 267 | 66,599 | 22.0 | 9.7 | 15.02 | 53.2 | 0.85 | 1.0 | 0 |
| n6-batch-off-slh192f-shake-tls | 852c000 | 6 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,490 | 14,513 | 16,815 | yes | yes | 20 | 33,757 | 8.4 | 8.8 | 63.94 | 13.6 | 3.86 | 1.0 | 0 |
| n6-batch-off-slh192f-shake-tls | 852c000 | 6 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=off | 2,000 | 1,527 | 14,827 | 17,262 | yes | yes | 20 | 32,671 | 8.3 | 8.8 | 63.91 | 13.4 | 3.83 | 1.0 | 0 |
| n6-batch-tick-mldsa44-tls | 852c000 | 6 | mldsa44 | mldsa44 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,988 | 301 | 432 | yes | yes | 303 | 19,238 | 6.4 | 3.1 | 0.11 | 21.1 | 0.04 | 1.0 | 0 |
| n6-batch-tick-mldsa44-tls | 852c000 | 6 | mldsa44 | mldsa44 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,991 | 303 | 440 | yes | yes | 300 | 19,203 | 6.4 | 3.1 | 0.12 | 21.0 | 0.04 | 1.0 | 0 |
| n6-batch-tick-mldsa65-tls | 852c000 | 6 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,989 | 313 | 497 | yes | yes | 300 | 20,557 | 6.8 | 3.1 | 0.18 | 20.9 | 0.06 | 1.0 | 0 |
| n6-batch-tick-mldsa65-tls | 852c000 | 6 | mldsa44 | mldsa65 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,992 | 310 | 499 | yes | yes | 300 | 20,534 | 6.8 | 3.1 | 0.18 | 20.9 | 0.06 | 1.0 | 0 |
| n6-batch-tick-mldsa87-secret | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,991 | 297 | 419 | yes | yes | 300 | 24,509 | 8.1 | 3.5 | 0.22 | 20.9 | 0.08 | 1.0 | 0 |
| n6-batch-tick-mldsa87-secret | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,991 | 298 | 426 | yes | yes | 300 | 24,500 | 8.1 | 3.5 | 0.21 | 20.9 | 0.08 | 1.0 | 0 |
| n6-batch-tick-mldsa87-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,985 | 315 | 491 | yes | yes | 302 | 22,768 | 7.5 | 3.2 | 0.21 | 20.9 | 0.08 | 1.0 | 0 |
| n6-batch-tick-mldsa87-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,992 | 319 | 492 | yes | yes | 300 | 22,583 | 7.5 | 3.2 | 0.21 | 20.9 | 0.08 | 1.0 | 0 |
| n6-batch-tick-slh192f-sha2-secret | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,985 | 361 | 490 | yes | yes | 303 | 73,701 | 24.4 | 7.0 | 14.81 | 20.9 | 0.90 | 1.0 | 0 |
| n6-batch-tick-slh192f-sha2-secret | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=secret VOTE_BATCH=tick | 2,000 | 1,991 | 362 | 487 | yes | yes | 300 | 73,125 | 24.3 | 7.0 | 14.78 | 20.8 | 0.90 | 1.0 | 0 |
| n6-batch-tick-slh192f-sha2-tls | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,989 | 351 | 518 | yes | yes | 300 | 70,971 | 23.5 | 6.0 | 14.69 | 20.8 | 0.90 | 1.0 | 0 |
| n6-batch-tick-slh192f-sha2-tls | 852c000 | 6 | mldsa44 | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,990 | 351 | 517 | yes | yes | 300 | 70,224 | 23.3 | 6.0 | 14.69 | 20.8 | 0.90 | 1.0 | 0 |
| n6-batch-tick-slh192f-shake-tls | 852c000 | 6 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,808 | 4,990 | 7,349 | yes | yes | 65 | 40,219 | 12.1 | 9.4 | 64.06 | 13.4 | 3.95 | 1.0 | 0 |
| n6-batch-tick-slh192f-shake-tls | 852c000 | 6 | mldsa44 | slh192f-shake | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,860 | 3,004 | 5,122 | yes | yes | 79 | 42,412 | 13.1 | 9.9 | 64.14 | 14.0 | 3.99 | 1.0 | 0 |
| n6-cnsa-mldsa87acct-b98-noop | 852c000 | 6 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,716 | 446 | 660 | yes | yes | 599 | 1,800 | 19.1 | 27.3 | 0.23 | 20.8 | 0.09 | 25.2 | 0 |
| n6-cnsa-mldsa87acct-b98-noop | 852c000 | 6 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,478 | 482 | 656 | yes | yes | 599 | 1,714 | 28.4 | 43.1 | 0.24 | 20.8 | 0.09 | 25.3 | 0 |
| n6-cnsa-mldsa87acct-b98-noop | 852c000 | 6 | mldsa87 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 128,000 | 127,421 | 542 | 904 | yes | yes | 600 | 1,680 | 35.7 | 56.0 | 0.25 | 20.8 | 0.10 | 25.2 | 0 |
| n6-cnsa-mldsa87acct-unbatched-noop | 852c000 | 6 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 8,000 | 7,975 | 340 | 480 | yes | yes | 600 | 30,175 | 40.1 | 16.4 | 0.23 | 20.8 | 0.09 | 1.0 | 0 |
| n6-cnsa-mldsa87acct-unbatched-noop | 852c000 | 6 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,959 | 394 | 525 | yes | yes | 600 | 29,228 | 77.7 | 32.2 | 0.24 | 20.8 | 0.09 | 1.0 | 0 |
| n6-cnsa-mldsa87acct-unbatched-noop | 852c000 | 6 | mldsa87 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,867 | 515 | 753 | yes | yes | 599 | 28,795 | 152.9 | 68.6 | 0.28 | 20.9 | 0.11 | 1.0 | 0 |
| n6-cnsa-slh128s-b98-slhcons-noop | 852c000 | 6 | slh128s 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,880 | 443 | 633 | yes | yes | 600 | 5,778 | 30.7 | 20.3 | 15.14 | 20.8 | 0.91 | 25.2 | 0 |
| n6-cnsa-slh128s-b98-slhcons-noop | 852c000 | 6 | slh128s 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 63,768 | 523 | 678 | yes | yes | 600 | 4,056 | 43.1 | 37.1 | 15.52 | 20.8 | 0.95 | 25.2 | 0 |
| n6-cnsa-slh128s-b98-slhcons-noop | 852c000 | 6 | slh128s 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 100,000 | 99,615 | 570 | 849 | yes | yes | 600 | 3,432 | 57.0 | 56.7 | 16.05 | 20.8 | 0.97 | 25.3 | 0 |
| n6-cnsa-slh192f-b98-noop | 852c000 | 6 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,952 | 454 | 676 | yes | yes | 600 | 9,977 | 26.5 | 34.3 | 0.24 | 20.8 | 0.09 | 25.0 | 0 |
| n6-cnsa-slh192f-b98-noop | 852c000 | 6 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,824 | 567 | 863 | yes | yes | 600 | 9,460 | 50.2 | 70.3 | 0.27 | 20.9 | 0.11 | 25.2 | 0 |
| n6-cnsa-slh192f-b98-noop | 852c000 | 6 | slh192f 98% makers | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 64,000 | 23,387 | 843 | 2,850 | yes | yes | 600 | 16,874 | 65.8 | 108.3 | 0.30 | 21.1 | 0.12 | 25.2 | 4,855,376 |
| n6-cnsa-slh192f-b98-slhcons-noop | 852c000 | 6 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 16,000 | 15,923 | 529 | 717 | yes | yes | 602 | 15,965 | 42.4 | 37.3 | 15.78 | 20.9 | 0.95 | 25.0 | 0 |
| n6-cnsa-slh192f-b98-slhcons-noop | 852c000 | 6 | slh192f 98% makers | slh192f-sha2 | noop | TRANSPORT=tls VOTE_BATCH=tick | 32,000 | 31,792 | 641 | 971 | yes | yes | 600 | 12,399 | 65.7 | 75.3 | 16.85 | 21.0 | 1.02 | 25.2 | 0 |
| n6-cnsa-slh192f-unbatched-noop | 852c000 | 6 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 500 | 498 | 374 | 518 | yes | yes | 600 | 245,266 | 20.4 | 21.9 | 0.23 | 20.8 | 0.09 | 1.0 | 0 |
| n6-cnsa-slh192f-unbatched-noop | 852c000 | 6 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 1,000 | 996 | 431 | 573 | yes | yes | 600 | 230,312 | 38.2 | 43.8 | 0.25 | 20.9 | 0.10 | 1.0 | 0 |
| n6-cnsa-slh192f-unbatched-noop | 852c000 | 6 | slh192f | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick | 2,000 | 1,991 | 545 | 693 | yes | yes | 600 | 222,470 | 73.8 | 99.2 | 0.29 | 23.4 | 0.11 | 1.0 | 0 |
| n6-secret-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=secret | 32,000 | 31,932 | 280 | 450 | yes | yes | 0 | 4,597 | 24.5 | 17.0 | - | - | - | 4.2 | 0 |
| n6-secret-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=secret | 48,000 | 47,871 | 351 | 680 | yes | yes | 0 | 4,409 | 35.2 | 25.7 | - | - | - | 4.2 | 0 |
| n6-secret-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=secret | 64,000 | 63,621 | 386 | 729 | yes | yes | 0 | 4,328 | 45.9 | 34.0 | - | - | - | 4.2 | 0 |
| n6-secret-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=secret | 64,000 | 63,820 | 329 | 435 | yes | yes | 0 | 1,341 | 14.3 | 24.3 | - | - | - | 25.2 | 0 |
| n6-secret-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=secret | 96,000 | 95,584 | 384 | 568 | yes | yes | 0 | 1,249 | 19.9 | 36.9 | - | - | - | 25.2 | 0 |
| n6-secret-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=secret | 128,000 | 127,540 | 453 | 589 | yes | yes | 0 | 1,198 | 25.5 | 49.6 | - | - | - | 25.2 | 0 |
| n6-secret-slh128s-b80-noop | 0c3b0b3 | 6 | slh128s 80% makers | mldsa87 | noop | TRANSPORT=secret | 8,000 | 7,978 | 320 | 578 | yes | yes | 0 | 14,326 | 19.0 | 11.5 | - | - | - | 4.2 | 0 |
| n6-secret-slh128s-b80-noop | 0c3b0b3 | 6 | slh128s 80% makers | mldsa87 | noop | TRANSPORT=secret | 16,000 | 15,931 | 379 | 637 | yes | yes | 0 | 13,190 | 35.0 | 22.0 | - | - | - | 4.2 | 0 |
| n6-secret-slh128s-b80-noop | 0c3b0b3 | 6 | slh128s 80% makers | mldsa87 | noop | TRANSPORT=secret | 32,000 | 23,141 | 488 | 754 | yes | yes | 0 | 16,270 | 62.8 | 40.0 | - | - | - | 4.2 | 1,054,620 |
| n6-secret-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=secret | 32,000 | 31,912 | 334 | 530 | yes | yes | 0 | 2,951 | 15.7 | 17.9 | - | - | - | 25.2 | 0 |
| n6-secret-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=secret | 64,000 | 63,766 | 417 | 675 | yes | yes | 0 | 2,667 | 28.3 | 34.7 | - | - | - | 25.2 | 0 |
| n6-secret-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=secret | 100,000 | 99,723 | 457 | 797 | yes | yes | 0 | 2,556 | 42.5 | 54.8 | - | - | - | 25.3 | 0 |
| n6-switch-mldsa87-slh192f-sha2-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,988 | 313 | 505 | yes | yes | 301 | 23,082 | 7.6 | 3.2 | 0.21 | 21.0 | 0.08 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-sha2-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,989 | 315 | 498 | yes | yes | 300 | 28,437 | 9.4 | 3.6 | 2.02 | 20.9 | 0.19 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-sha2-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,990 | 353 | 521 | yes | yes | 300 | 70,271 | 23.3 | 6.1 | 14.70 | 20.9 | 0.89 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-sha2-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-sha2 --epoch-length 300 | 2,000 | 1,991 | 344 | 518 | yes | yes | 300 | 70,143 | 23.3 | 6.1 | 14.69 | 20.9 | 0.90 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-shake-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,986 | 311 | 447 | yes | yes | 301 | 22,612 | 7.5 | 3.2 | 0.21 | 20.9 | 0.08 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-shake-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,924 | 327 | 2,569 | yes | yes | 272 | 25,242 | 8.1 | 4.0 | 5.77 | 20.0 | 0.40 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-shake-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,850 | 4,391 | 6,424 | yes | yes | 73 | 41,188 | 12.7 | 9.7 | 64.08 | 13.7 | 3.97 | 1.0 | 0 |
| n6-switch-mldsa87-slh192f-shake-batch-tls | 852c000 | 6 | mldsa44 | mldsa87 | noop | TRANSPORT=tls VOTE_BATCH=tick --consensus-switch 2:slh192f-shake --epoch-length 300 | 2,000 | 1,857 | 4,596 | 6,156 | yes | yes | 71 | 40,793 | 12.6 | 9.7 | 64.12 | 13.7 | 3.98 | 1.0 | 0 |
| n6-tls-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=tls | 32,000 | 31,932 | 322 | 541 | yes | yes | 0 | 4,422 | 23.5 | 16.1 | - | - | - | 4.2 | 0 |
| n6-tls-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=tls | 48,000 | 47,834 | 362 | 590 | yes | yes | 0 | 4,270 | 34.0 | 24.0 | - | - | - | 4.2 | 0 |
| n6-tls-mldsa44-b80-noop | 0c3b0b3 | 6 | mldsa44 80% makers | mldsa87 | noop | TRANSPORT=tls | 64,000 | 63,730 | 416 | 708 | yes | yes | 0 | 4,192 | 44.5 | 31.8 | - | - | - | 4.2 | 0 |
| n6-tls-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=tls | 64,000 | 63,770 | 354 | 615 | yes | yes | 0 | 1,272 | 13.5 | 24.4 | - | - | - | 25.2 | 0 |
| n6-tls-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=tls | 96,000 | 95,666 | 396 | 825 | yes | yes | 0 | 1,195 | 19.0 | 37.4 | - | - | - | 25.2 | 0 |
| n6-tls-mldsa44-b98-noop | 0c3b0b3 | 6 | mldsa44 98% makers | mldsa87 | noop | TRANSPORT=tls | 128,000 | 127,449 | 466 | 853 | yes | yes | 0 | 1,154 | 24.5 | 48.0 | - | - | - | 25.2 | 0 |
| n6-tls-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls | 32,000 | 31,860 | 362 | 604 | yes | yes | 0 | 2,811 | 14.9 | 17.6 | - | - | - | 25.2 | 0 |
| n6-tls-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls | 64,000 | 63,722 | 457 | 746 | yes | yes | 0 | 2,573 | 27.3 | 34.4 | - | - | - | 25.2 | 0 |
| n6-tls-slh128s-b98-noop | 0c3b0b3 | 6 | slh128s 98% makers | mldsa87 | noop | TRANSPORT=tls | 100,000 | 99,566 | 595 | 951 | yes | yes | 0 | 2,482 | 41.2 | 54.3 | - | - | - | 25.3 | 0 |

Written bytes per included transaction by stream kind, last step of each cell.

| cell | lane proposals | lane votes | commit QCs | app votes | app QCs | consensus | full commit QCs | get block |
|---|---|---|---|---|---|---|---|---|
| n25-batch-off-mldsa87-tls | 88,186 | 40,307 | 21,523 | 7,091 | 124,661 | 29,578 | 6,028 | 2,530 |
| n25-batch-off-slh192f-sha2-tls-2 | 262,321 | 224,809 | 153,846 | 33,698 | 596,765 | 107,614 | 25,564 | 2,529 |
| n25-batch-off-slh192f-sha2-tls | - | - | - | - | - | - | - | - |
| n25-batch-off-slh192f-shake-tls | 144,804 | 140,689 | 74,437 | 4,369 | 77,399 | 121,331 | 3,375 | 3,125 |
| n25-batch-tick-mldsa65-tls | 169,962 | 21,874 | 12,623 | 4,403 | 78,252 | 21,525 | 7,116 | 6,923 |
| n25-batch-tick-mldsa87-tls | 88,650 | 34,677 | 21,391 | 7,164 | 126,222 | 28,395 | 6,086 | 2,530 |
| n25-batch-tick-slh192f-sha2-secret | 272,844 | 221,835 | 160,995 | 54,227 | 960,594 | 170,983 | 40,619 | 2,530 |
| n25-batch-tick-slh192f-sha2-tls-load | 10,611 | 6,945 | 4,902 | 1,693 | 29,996 | 5,397 | 1,271 | 173 |
| n25-batch-tick-slh192f-sha2-tls | 271,770 | 221,688 | 159,529 | 54,013 | 956,817 | 172,342 | 40,594 | 2,530 |
| n25-batch-tick-slh192f-shake-tls | 172,491 | 150,021 | 139,848 | 10,209 | 180,312 | 55,862 | 7,703 | 2,562 |
| n25-cnsa-mldsa87acct-b98-clob | 8,824 | 1,362 | 850 | 282 | 4,953 | 1,138 | 240 | 322 |
| n25-cnsa-mldsa87acct-b98-erc20 | 8,850 | 1,083 | 677 | 225 | 3,953 | 882 | 191 | 332 |
| n25-cnsa-slh128s-b98-noop | 9,910 | 691 | 423 | 144 | 2,527 | 596 | 122 | 388 |
| n25-cnsa-slh192f-b98-noop-r20 | 37,382 | 1,474 | 874 | 302 | 5,321 | 1,244 | 254 | 1,510 |
| n25-cnsa-slh192f-b98-noop | 73,819 | 3,358 | 2,050 | 696 | 12,248 | 2,857 | 580 | 2,976 |
| n25-cnsa-slh192f-b98-slhcons-noop | 1,412,668 | 331,408 | 234,530 | 73,754 | 1,333,529 | 254,923 | 102,238 | 104,037 |
| n25-cons-mldsa44-tls | 75,498 | 24,091 | 11,475 | 3,773 | 65,801 | 19,482 | 3,592 | 2,531 |
| n25-cons-mldsa65-secret | 80,717 | 30,098 | 15,699 | 5,107 | 89,465 | 23,538 | 4,575 | 2,531 |
| n25-cons-mldsa65-tls | 80,634 | 30,276 | 15,760 | 5,103 | 89,408 | 23,526 | 4,571 | 2,530 |
| n25-cons-slh192f-sha2-tls | 333,230 | 204,879 | 135,183 | 30,230 | 551,273 | 108,353 | 50,340 | 8,020 |
| n25-cons-slh192f-shake-secret | 141,491 | 146,525 | 74,996 | 4,402 | 77,980 | 112,814 | 4,094 | 4,741 |
| n25-cons-slh192f-shake-tls | 143,425 | 144,896 | 69,248 | 4,060 | 71,924 | 126,481 | 3,127 | 5,055 |
| n25-ed25519-votes-all-secret | 2,854 | 3,370 | 615 | 23 | 299 | 843 | 100 | 116 |
| n25-ed25519-votes-all-tls | 2,861 | 3,373 | 585 | 22 | 285 | 832 | 99 | 116 |
| n25-ed25519-votes-owner-secret | 2,858 | 771 | 585 | 22 | 285 | 828 | 99 | 116 |
| n25-ed25519-votes-owner-tls-2 | 2,852 | 769 | 584 | 22 | 284 | 832 | 99 | 116 |
| n25-ed25519-votes-owner-tls | 3,494 | 747 | 585 | 23 | 296 | 833 | 137 | 144 |
| n25-hashonly-slh192f-b98-noop-r20 | 138,339 | 35,802 | 26,027 | 8,739 | 154,826 | 27,894 | 6,571 | 4,430 |
| n25-switch-mldsa65-slh192f-shake-tls | 138,734 | 137,808 | 71,068 | 4,200 | 74,233 | 122,501 | 3,220 | 5,280 |
| n25-switch-mldsa87-slh192f-sha2-batch-tls | 272,130 | 221,634 | 159,465 | 54,004 | 956,655 | 172,173 | 40,585 | 2,530 |
| n25-switch-mldsa87-slh192f-sha2-pervote-tls | 262,239 | 224,961 | 147,719 | 33,756 | 596,866 | 107,491 | 25,692 | 2,540 |
| n25-switch-mldsa87-slh192f-shake-batch-tls | 181,702 | 153,854 | 132,609 | 10,771 | 191,017 | 45,973 | 10,724 | 2,598 |
| n25-tls-mldsa87acct-b98-noop | 6,817 | 690 | 419 | 144 | 2,528 | 584 | 122 | 260 |
| n25-tls-mldsa87acct-unbatched-noop | 116,893 | 4,314 | 2,590 | 897 | 15,746 | 3,690 | 764 | 4,715 |
| n25-tls-slh192f-b98-noop | 126,484 | 6,556 | 4,038 | 1,367 | 24,047 | 5,548 | 1,151 | 5,065 |
| n25-tls-slh192f-unbatched-noop | 884,023 | 34,491 | 20,665 | 7,160 | 125,890 | 29,777 | 5,949 | 35,832 |
| n40-batch-off-mldsa87-tls | 166,419 | 121,538 | 88,159 | 18,489 | 507,718 | 88,775 | 15,026 | 2,548 |
| n40-batch-off-slh192f-sha2-tls-r2 | 553,554 | 625,412 | 592,941 | 63,758 | 1,764,894 | 206,556 | 103,961 | 2,847 |
| n40-batch-off-slh192f-sha2-tls | - | - | - | - | - | - | - | - |
| n40-batch-tick-mldsa87-tls | 167,290 | 99,934 | 88,911 | 18,647 | 512,087 | 85,807 | 15,165 | 2,548 |
| n40-cnsa-mldsa87acct-b98-noop | 11,633 | 1,995 | 1,717 | 375 | 10,317 | 1,777 | 306 | 261 |
| n40-cnsa-slh128s-b98-noop | 16,667 | 1,995 | 1,762 | 374 | 10,277 | 1,750 | 306 | 390 |
| n40-ed25519-votes-all-tls | 4,776 | 13,993 | 2,403 | 58 | 1,143 | 3,342 | 248 | 118 |
| n40-ed25519-votes-owner-tls | 4,792 | 2,818 | 2,428 | 58 | 1,154 | 3,335 | 249 | 118 |
| n40-hashonly-slh192f-b98-noop | 84,335 | 36,560 | 42,137 | 7,746 | 214,676 | 25,270 | 5,600 | 1,495 |
| n40-switch-mldsa87-slh192f-sha2-batch-tls | 613,137 | 585,525 | 671,156 | 139,096 | 3,850,454 | 453,008 | 100,632 | 2,548 |
| n40-switch-mldsa87-slh192f-shake-batch-tls | 307,141 | 402,982 | 433,189 | 17,539 | 495,693 | 381,856 | 74,019 | 3,842 |
| n6-batch-off-mldsa44-tls | 13,284 | 849 | 168 | 188 | 1,146 | 706 | 273 | 2,503 |
| n6-batch-off-mldsa65-tls | 13,542 | 1,102 | 228 | 255 | 1,557 | 918 | 351 | 2,503 |
| n6-batch-off-mldsa87-tls | 13,945 | 1,547 | 310 | 354 | 2,169 | 1,233 | 467 | 2,503 |
| n6-batch-off-slh192f-sha2-tls | 23,046 | 10,777 | 2,410 | 2,407 | 14,828 | 7,721 | 2,859 | 2,503 |
| n6-batch-off-slh192f-shake-tls | 18,787 | 5,570 | 1,108 | 221 | 1,363 | 2,822 | 282 | 2,496 |
| n6-batch-tick-mldsa44-tls | 13,318 | 836 | 168 | 192 | 1,169 | 716 | 277 | 2,503 |
| n6-batch-tick-mldsa65-tls | 13,584 | 1,103 | 228 | 259 | 1,578 | 900 | 356 | 2,503 |
| n6-batch-tick-mldsa87-secret | 13,982 | 1,502 | 309 | 358 | 2,197 | 1,242 | 471 | 2,503 |
| n6-batch-tick-mldsa87-tls | 13,978 | 1,500 | 309 | 358 | 2,196 | 1,242 | 471 | 2,503 |
| n6-batch-tick-slh192f-sha2-secret | 23,326 | 10,844 | 2,302 | 2,694 | 16,607 | 8,638 | 3,198 | 2,503 |
| n6-batch-tick-slh192f-sha2-tls | 23,342 | 10,853 | 2,317 | 2,698 | 16,611 | 8,649 | 3,199 | 2,503 |
| n6-batch-tick-slh192f-shake-tls | 21,180 | 7,949 | 1,937 | 758 | 4,668 | 2,460 | 918 | 2,510 |
| n6-cnsa-mldsa87acct-b98-noop | 1,324 | 23 | 5 | 6 | 34 | 19 | 7 | 260 |
| n6-cnsa-mldsa87acct-unbatched-noop | 23,687 | 93 | 19 | 22 | 138 | 78 | 29 | 4,711 |
| n6-cnsa-slh128s-b98-slhcons-noop | 2,157 | 217 | 46 | 54 | 331 | 173 | 64 | 388 |
| n6-cnsa-slh192f-b98-noop | 13,644 | 127 | 26 | 31 | 187 | 106 | 40 | 2,703 |
| n6-cnsa-slh192f-b98-slhcons-noop | 8,123 | 676 | 148 | 169 | 1,038 | 541 | 200 | 1,497 |
| n6-cnsa-slh192f-unbatched-noop | 180,463 | 1,495 | 305 | 358 | 2,190 | 1,240 | 461 | 35,809 |
| n6-secret-mldsa44-b80-noop | 3,347 | 48 | 10 | 11 | 68 | 39 | 15 | 659 |
| n6-secret-mldsa44-b98-noop | 884 | 24 | 5 | 6 | 34 | 19 | 7 | 172 |
| n6-secret-slh128s-b80-noop | 12,781 | 130 | 27 | 31 | 187 | 106 | 40 | 2,528 |
| n6-secret-slh128s-b98-noop | 1,968 | 30 | 6 | 7 | 43 | 25 | 9 | 387 |
| n6-switch-mldsa87-slh192f-sha2-batch-tls | 23,322 | 10,842 | 2,283 | 2,701 | 16,604 | 8,638 | 3,198 | 2,503 |
| n6-switch-mldsa87-slh192f-shake-batch-tls | 20,567 | 7,674 | 1,888 | 693 | 4,260 | 2,346 | 828 | 2,508 |
| n6-tls-mldsa44-b80-noop | 3,341 | 48 | 10 | 11 | 68 | 39 | 15 | 657 |
| n6-tls-mldsa44-b98-noop | 885 | 25 | 5 | 6 | 34 | 19 | 7 | 172 |
| n6-tls-slh128s-b98-noop | 1,971 | 31 | 6 | 7 | 43 | 25 | 9 | 387 |
