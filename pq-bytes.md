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

## Recommendation

1. **Stop validators fetching their own lane blocks again.** No SIP-5 change,
   no cryptography, helps classical transactions too. It removes 38% to 43%
   of all bytes on the wire at the 2,000 tx/s step **[measured]**.
2. **Add FN-DSA-512 as a SIP-5 algorithm once FIPS 206 is final and an
   audited implementation exists.** A transaction falls from 2,491 B to
   737 B and the wire from 42.0 kB to 20.2 kB per transaction; with (1) it
   is 14.6 kB, 65% under the baseline, and the network carries 4,000 tx/s of
   noop and ERC-20 transfers at sub-second finality where ML-DSA-44 stalls
   below 2,000 **[measured]**. It needs one SIP-5 addition (an algorithm
   id) and carries real signer-side risk, set out below. Do not ship the
   `fn-dsa` crate used here: it is unaudited and tracks a draft.
3. **Specify same-sender Merkle batching as a SIP-5 amendment for high-rate
   senders.** One ML-DSA-44 signature over 16 transactions is 222 B per
   transaction, 91% less, with FIPS 204 unchanged **[measured in the
   bench, not raced]**. It is the only large win that keeps ML-DSA.
4. Do not pursue generic compression of signatures, entropy coding of
   ML-DSA, erasure coding at this committee size, LMS/XMSS for accounts, or
   proof aggregation inside the lane tick. The measurements below rule each
   out.

## Ranked table

Wire bytes are everything all six validators sent divided by included
transactions, noop workload at 2,000 tx/s offered, unless the row says
otherwise. Stored bytes are per transaction in a lane block; nodes store
lane blocks whole **[inferred from the code]**.

| # | Technique | Tx bytes (stored) | Wire B/tx | CPU | SIP-5 change | Risk | Status |
|---:|---|---:|---:|---|---|---|---|
| – | ML-DSA-44 baseline | 2,491 | 42,020 | sign 485 µs, verify 100 µs | – | `fips204` 0.4.6 unaudited | measured |
| 1 | Validators execute the lane blocks they hold | 2,491 | 25,796 (−39%) | none | none | low; block still checked against its header hash | measured, raced |
| 2 | FN-DSA-512 | 737 | 20,193 (−52%) | sign 279 µs, verify 18 µs | new algorithm id | high: draft standard, floating-point signer, unaudited crate | measured, raced |
| 1+2 | Both | 737 | 14,579 (−65%) | as 2 | as 2 | as 2 | measured, raced |
| 3 | Same-sender Merkle batch, N=16 (N=64) | 222 (109) | not raced | verify 6.8 µs/tx (2.6 µs/tx) | new transaction form | medium: new replay and atomicity rules | measured in bench |
| 4 | Signature segregation (prune after finality) | 71 on pruned nodes, 2,491 on archives | follower stream 2,502 → ~71; validator streams unchanged | none | witness commitment in the block; availability rule | medium: later verification depends on archives | modelled |
| 5 | SLH-DSA-SHA2-128-24 (SP 800-230 draft) | 3,927 vs 7,927 | not raced | signing slower than 128s per the draft | new algorithm id and a hard 2^24 signature cap per key | high: forgery risk past the cap, draft | modelled |
| 6 | LMS (H10/W8) | 1,523 | not raced | sign 1.25 ms, verify 1.30 ms | new algorithm id, stateful keys | very high: one reused state index forges | measured in bench |
| 7 | zstd on whole lane blocks | 2,491 → ~2,440 (−2.0% noop, −4.6% ERC-20) | same ratio | 86–209 MB/s per core | none (transport only) | low | measured |
| 8 | ML-DSA hint coding | 2,452 (−1.6%) | same ratio | encode 19 µs, decode 22 µs | none if decoded before hashing | low, not worth it | measured |
| 9 | STARK aggregation of signatures | ~0 per tx at large N | not raced | 8.6 s to prove 256 Lamport signatures | signatures replaced by a proof | very high | measured proxy |
| 10 | Erasure-coded proposals | 2,491 | no reduction at N=6 | – | none | – | modelled |
| 11 | Generic compression of single signatures or transactions | 2,491 | 0% to −1.4%, −3.3% with a dictionary | – | none | – | measured |
| 12 | Public keys out of transactions | already done | – | – | none | – | confirmed |

## Race: N=6 and a follower, 120 s per step

One machine (8 vCPU Xeon, 31 GB), six validators, one follower and the load
generator together, as in Team A's race. `scripts/pq-race.sh` with
`VARIANTS="sip5 sip5-local sip5-fn sip5-fn-local" RATES="2000 4000"
STEP_SECS=120`. AppHash agreed across all validators and the follower in all
twelve networks **[measured]**.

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

## 4. Same-sender Merkle batching **[measured in bench]**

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

Covered in the race section. The change is in `seth-p2p`'s `Follower`
(`with_local`) and `seth-follow`, enabled by `SETH_LOCAL_BLOCKS`. The block
taken from the validator's own state is checked against the header hash in
the finalized road with the same `verify_block` call as a fetched block, so
no trust changes. If the validator does not hold the block it retries for
2 s (100 × 20 ms) and then asks peers as before; a production version
should wait on a notification instead of polling.

Pull-based or erasure-coded proposal dissemination was not built, for the
reason in the race section: proposals are already at 5.9 of a minimum 5
copies.

After this change the remaining non-payload traffic is votes and QCs, about
5.2 kB per transaction at 2,000 tx/s, a per-tick cost independent of
transaction size. With FN-DSA-512 it is larger than the signatures
themselves and is the next thing to cut.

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
| Local block lookup stalls 2 s per block a proposer withholds from one validator | NOT WITHIN: delays one validator's execution, not block production, and the 2.5 s row excludes malicious proposers; the proposer row needs ≥10 minutes |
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

- Batching, segregation and SLH-DSA-128-24 were not raced.
- No prover for real ML-DSA or SLH-DSA verification was run; LaBRADOR was
  not run; XMSS was not measured.
- The race ran two rates per workload (2,000 and 4,000 tx/s). An earlier
  run with an 8,000 tx/s step ran the machine out of memory.
- `scripts/conformance.sh` was not run: the specs checkout is not on this
  machine.

## Reproducing

```
cargo run --release -p seth-pqbytes -- compress target/race/presigned/mldsa44-*.txs
cargo run --release -p seth-pqbytes -- mldsa target/race/presigned/mldsa44-*.txs
cargo run --release -p seth-pqbytes -- slh 1024
cargo run --release -p seth-pqbytes -- batch
cargo run --release -p seth-pqbytes -- schemes
PQ_RACE_DIR=$PWD/target/race PQ_RACE_OUT=$PWD/target/race.json SIZES=6 \
  VARIANTS="sip5 sip5-local sip5-fn sip5-fn-local" RATES="2000 4000" \
  STEP_SECS=120 scripts/pq-race.sh
```

The raw outputs of these runs are on branch `masih/1796453199-pq-bytes` under
`pq-bytes/`; they are not kept here. Nor are the `sip5-local` and `sip5-fn-local`
variants, `with_local` and `SETH_LOCAL_BLOCKS`: the race command runs as
written on that branch only, and here with those two variants left out.
