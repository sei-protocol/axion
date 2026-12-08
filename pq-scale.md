# Scaling post-quantum authorization in Seth

The primary account scheme is ML-DSA-65 (FIPS 204, `alg_id` 0x08). ML-DSA-87
(`0x09`) is optional, and SLH-DSA-SHAKE-192f (FIPS 205, `0x0b`) is the
backup. The measured signatures are 4,627 and 35,664 bytes, so what a
signature costs in bytes bounds throughput before its verification does. This
report records what one signature over a sender's transactions (`PQBatchTx`)
buys for each.

Every number is tagged **[measured]** or **[inferred]**. Measured numbers
come from one 8-core virtual machine (Intel Xeon) running six validators, one
follower and the load generator over loopback, so the nodes and the signer
share the cores and the absolute rates are far below what a host per
validator gives. Read them as ratios between rows. Earlier revisions of this
report raced schemes that are now retired on a 96-vCPU host; their numbers
are not kept here.

## Summary

| Scheme | Mode | Transaction bytes | Highest rate included in full | Rate at saturation |
|---|---|---:|---:|---:|
| ML-DSA-87 | lone | 4,698 | 989 tx/s of 1,000 offered | 1,416 tx/s of 2,000 offered |
| ML-DSA-87 | 16 per signature | 365 | 15,653 tx/s of 16,000 offered | 15,707 tx/s of 24,000 offered |
| SLH-DSA-SHAKE-192f | lone | 35,735 | 96 tx/s of 100 offered | 36 tx/s of 200 offered |
| SLH-DSA-SHAKE-192f | 16 per signature | 2,305 | 783 tx/s of 800 offered | 751 tx/s of 1,600 offered |

All **[measured]**: no-op transfers, 20 s open-loop steps, and the
application hash agreed on all seven nodes at the end of each run. Batching
16 transactions under one signature carries 11 times the ML-DSA-87 rate and
8 times the SLH-DSA-SHAKE-192f rate on the same machine.

## Same-sender batching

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
| A member the block rejects | When another member of the batch runs in the block, the sender pays the rejected member's surcharge at the base fee, up to its balance, after the block's last transaction. No receipt, no nonce change. |
| `MaxPQAuthBytesPerBlock` | A batch counts as a unit and is unauthorized whole when it does not fit. |
| Pool requeue | When a block runs part of a batch's nonce range, the rest of the batch and the sender's later pooled transactions are dropped. |
| Hash and receipt | Per member, `keccak256` of its own encoding; `eth_sendRawTransaction` returns the leader's hash. |

Known gaps: whole-batch replacement, an RPC that returns every member's
hash, and spec vectors. A sender whose batch is dropped must sign again;
nothing tells it so today except the missing receipts.


## Measurements

### Bytes and cost by batch size

`cargo run --release -p seth-pqscale -- batch`, a 68-byte call per
transaction, one core **[measured]**:

| Scheme | Per signature | Auth B/tx | Block B/tx | Surcharge gas/tx | Sign µs/tx | Verify µs/tx |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-87 | 1 | 4,653 | 4,768 | 206,548 | 356 | 115 |
| ML-DSA-87 | 16 | 317 | 431 | 13,434 | 49 | 8.8 |
| ML-DSA-87 | 64 | 100 | 214 | 3,770 | 7.0 | 3.5 |
| ML-DSA-87 | 256 | 48 | 162 | 1,386 | 3.4 | 2.1 |
| SLH-DSA-SHAKE-192f | 1 | 35,690 | 35,805 | 5,273,140 | 74,730 | 3,941 |
| SLH-DSA-SHAKE-192f | 16 | 2,257 | 2,371 | 330,096 | 4,763 | 251 |
| SLH-DSA-SHAKE-192f | 64 | 585 | 699 | 82,936 | 1,188 | 67 |
| SLH-DSA-SHAKE-192f | 256 | 169 | 283 | 21,177 | 299 | 18 |

ML-DSA-87 signing rejects and retries, so its time per signature varies
between runs from 250 to 750 µs. `seth-pqscale impls` races the
implementations: `libcrux-ml-dsa` verifies ML-DSA-87 in 117 µs against 300
for `fips204`, and RustCrypto `slh-dsa` verifies SLH-DSA-SHAKE-192f in 4.1 ms
against 7.6 for `fips205` **[measured]**. Verification gas is priced from
these at 50,000 per 44 µs: 130,000 and 4,700,000.

### Races

`SIZES=6 WORKLOADS=noop STEP_SECS=20 ACCOUNTS=1000 scripts/pq-race.sh` with
`VARIANTS=sip5`, `sip5-slh`, and `sip5-batch` and `sip5-slh-batch` under
`MAKER_SHARE=100 MAKER_RATE=160` **[measured]**:

| Variant | Offered tx/s | Included tx/s | Finality p50 ms | Validator cores | Refused by RPC |
|---|---:|---:|---:|---:|---:|
| ML-DSA-87 lone | 1,000 | 989 | 291 | 4.6 | 0 |
| | 2,000 | 1,416 | 3,716 | 6.8 | 0 |
| | 4,000 | 954 | 17,240 | 7.2 | 0 |
| | 8,000 | 1,111 | 11,895 | 6.7 | 73,254 |
| ML-DSA-87, 16 per signature | 8,000 | 7,788 | 344 | 3.9 | 0 |
| | 16,000 | 15,653 | 506 | 5.9 | 0 |
| | 24,000 | 15,707 | 4,092 | 6.7 | 101,360 |
| SLH-DSA-SHAKE-192f lone | 50 | 49 | 311 | 3.5 | 0 |
| | 100 | 96 | 552 | 6.1 | 0 |
| | 200 | 36 | 11,461 | 7.2 | 0 |
| | 400 | 13 | 10,878 | 7.4 | 0 |
| SLH-DSA-SHAKE-192f, 16 per signature | 400 | 394 | 318 | 2.7 | 0 |
| | 800 | 783 | 381 | 4.0 | 0 |
| | 1,600 | 751 | 426 | 5.0 | 16,800 |
| | 3,200 | 695 | 1,969 | 4.9 | 49,968 |

### What the races say

- Lone SLH-DSA-SHAKE-192f does not degrade gracefully. Past 100 tx/s the
  network includes fewer transactions the more it is offered, because each
  36 kB transaction is hashed, stored and sent to five peers: validators
  put 420 kB on the wire per included transaction at 100 tx/s and 1.4 MB at
  200 **[measured]**.
- The batched SLH-DSA-SHAKE-192f ceiling is not found. Validators used 5
  of 8 cores at 1,600 tx/s **[measured]** and the refusals are `bad nonce`,
  but those can be the load generator's own: it signs before the timed
  sends, then sends a sender's batches concurrently, and the pool refuses a
  batch that arrives ahead of the one before it. The runs do not tell that
  from a limit of the network.
- A binding signed by SLH-DSA-SHAKE-192f keys carries up to three
  signatures, about 107 kB and 15.8M gas of surcharge, close under the
  2^24 transaction gas cap **[inferred from the gas schedule]**.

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
> unit: a batch that does not fit whole is unauthorized whole. A batch is
> counted before its signature is verified, and stays counted when it fails.
>
> **Rejected members.** In an authorized batch of which at least one member
> has a receipt in the block, each member without one is charged its
> surcharge times `min(BASEFEE, max_fee_per_gas)`, or its sender's balance
> if that is less, after the block's last transaction and before the work
> of the block's end. The amount moves from the sender to the coinbase and
> changes nothing but the two balances: no receipt, no nonce, no block gas.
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

- One machine holds every node and the signer, so no rate here is a
  production rate, and nothing ran at 25 validators or on the ERC-20 and
  order-book workloads with these two schemes.
- Steps are 20 s; a longer step may find a lower sustainable rate.
- The batched SLH-DSA-SHAKE-192f ceiling of the network is not found, only
  the signer's.
