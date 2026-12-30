# Sedna consensus rules in Axion

This describes the feature-gated implementation of [Sedna](https://arxiv.org/abs/2512.17045v2). An absent `sedna_height` keeps it off. Build with `--features sedna` when `sedna_height` is set. If the SIP-5 registry is active, every validator also needs `pq`, so build with `--features pq,sedna`.

Activation, the wire format and checkpoint layout must agree across validators. V4 changes bundle admission and pricing. The wire format and symbol rows stay the same, but the genesis and local store fingerprints change on Sedna-enabled networks. Use a fresh V4 test chain with the same build on all validators. Earlier experimental checkpoints are incompatible. Networks without a configured activation height retain their existing fingerprints.

The pinned Chapter 03 and 07 activation fixtures describe V3. Axion checks that the V3 activation marker fails restoration. The V4 fixtures in `crates/axion-conformance/tests/sedna/v4.json` supply the new hash for the Chapter 03 Sedna genesis input and cover the current marker, its lattice contribution, proportional caps and fee boundaries.

## Ordinary transactions and reconstructed payloads

Before reconstruction, reserve gas for ordinary transactions using SIP-6 ordering against the applied parent. Exclude transactions above the block gas limit. Classical networks count types `0x00`, `0x01`, `0x02` and `0x04`. Axion PQ counts `0x70`, `0x71`, `0x72`, `0x74` and `0x76` before SIP-5 authorization. An ordinary transaction that fails authorization later can therefore defer a ready bundle. The Chapter 07 `road_gas_reservation` vectors cover both modes.

Encode the complete signed transaction, including its ML-DSA signature, into the symbols. The validator receiving a bundle at `sedna_sendBundle` checks the Ed25519 signature on the ID binding the pre-header and commitment, and the signature binding that ID to the addressed lane, indices and symbol bytes. A bad envelope can therefore be rejected locally. These checks authenticate the bundle sender. They cannot establish the spending account's authorization or prove that a sender encoded consistent symbols. Reconstruction checks the commitment before SIP-5 checks the inner transaction.

Drop malformed, over-reservation or classical reconstructed payloads without invalidating the road. Apply SIP-5 authorization and batch rules to the remaining reconstructed transactions alongside ordinary transactions. A failed authorization rejects the transaction and leaves the road valid.

## Submission and payment

Pass the EVM transaction's full gas limit to `plan_mds_with_gas` or `plan_rateless_with_gas` and use the same limit in `SendParams`. The convenience functions `plan_mds` and `plan_rateless` assume a 21,000-gas transfer. An unsupported reservation returns `None`. RPC admission checks the full signed `gas_limit` against the network transaction limit.

For a bundle with `s` symbols and signed threshold `K = decode_threshold`, the lane reserves `ceil(gas_limit × min(s, K) / K)`. This share counts against both the per-bundle cap and the lane gas quota. Once at least `K` distinct symbols arrive, the contributing shares cover at least the full limit. They can span multiple roads. Reconstruction requires the full limit to fit on one road.

When both queues have work, the producer alternates priority and initially limits Sedna to a quarter of the lane's gas, bytes and slots. This first plan still decides when to seal. At sealing, if the entire ordinary queue fits, the producer packs additional bundles in FIFO order until the next bundle would exceed a lane limit. A waiting ordinary batch prevents this extra fill. The per-bundle limits and the consensus rules are unchanged.

A bundle names the full 32-byte validator key. Both Ed25519 signatures use strict verification and weak sender keys are rejected. The signed header binds the sender, nonce, inclusive expiry, bid, payload and coding parameters, full gas limit and declared bounty. The transaction ID also commits to the hidden payload commitment.

Before submitting, fund `fee_address(evm_chain_id, &tx_id)` with a normal EVM transfer and wait for it to apply. The address is the last 20 bytes of SHA-256 over the concatenation of ASCII `axion/sedna/fees/v1`, the eight-byte big-endian EVM chain ID and the 32-byte transaction ID. This is a dedicated deposit for that ID, independent of the EVM sender's spending key. The synthetic balance of a missing testnet account cannot pay. **Only deposit what you intend to spend.** A replay may consume the remaining deposit before expiry. There is no withdrawal or automatic refund of excess funding.

The read-only RPC `sedna_getDeposits` takes one array of 1 to 64 deposit addresses as its positional parameter. Each address is 20 bytes in hex with a `0x` prefix. It returns one `[address, balance]` pair in request order for each entry, with a hex quantity for the actual balance at one applied head. Missing accounts return zero even on a testnet that assigns a synthetic balance through `eth_getBalance`. Invalid requests and state read errors fail the whole page. Polls use a separate worker limit from bundle admission. A balance snapshot does not reserve funds.

The live decoder prepares the lane mapping, deduplication, wire checks and transaction IDs while the previous road applies. It waits for the applied parent before reading deposit balances. A validator can reuse its last 1,024 successful local admission checks. Reuse requires the exact verifying key, signed ID, signed lane digest and both signatures. The decoder still checks ID binding, actual lane, expiry, reservation, price and payment. Replay with an empty cache gives identical charges, payloads and checkpoint rows.

Within a road, verify signatures at most once per distinct pair of lane and wire bytes. Share the strict header check only for identical sender keys, transaction IDs and header signatures. Each distinct lane bundle still needs its own strict signature check. Different payers can be processed in parallel. For each payer, scan forward in finalized order. Check up to 16 positions in parallel when the remaining deposit covers the whole group, including repeats. Failed verification leaves the balance available for later positions. Skip verification when a position costs more than the remaining balance and continue checking for cheaper bundles. Each verified, funded inclusion pays its signed `fee_per_byte × serialized_length` in wei. The bid must be positive and cover the base fee times the sum of these units.

- 16 per serialized byte
- One per 256 field operations, rounded up, for the transmitted rows
- One per unit of the bundle’s proportional gas reservation

The minimum unit price is one wei. Admission uses the maximum scheduled upcoming base fee and reserves funds on that validator through execution. Execution uses the applied parent's price for this road. Admission by multiple validators cannot guarantee payment. Finalized lane and transaction order decide which inclusions a finite deposit can pay for. Charge before deduplication, capacity checks and decoding, including repeated bundles, closed IDs before expiry and failed reconstructions. Invalid, expired and underfunded bundles are dropped without charging. Storage read failures abort processing. Fees are aggregated per deposit, debited through the block setup journal and credited to the network fee collector before ordinary execution. EVM gas fees remain separate. The bandwidth and work charge does not inflate EVM gas usage or produce a transaction receipt.

## Ordering and deviations from the paper

1. Autobahn voting remains stateless. In contrast to the validity assumption of Lemma 1, the execution layer drops invalid bundles after finality. The first verified, funded symbol for each index wins in finalized order.
2. For source count `k`, width `w` and retained row count `n`, a solve costs `k × n × (k + w)` field operations. The wire checks bound a solve including all 16 repair rows to 18,750,000 operations and each row to 256 operations per byte including its four-byte index. The road budget is 150,000,000. Each bundle’s proportional gas reservation is capped at the larger of 21,000 and 128 times its wire length. These are deterministic accounting units, not a guaranteed wall-clock runtime.
3. Older ready roads have priority. Within one road, rank by zero-based completion number within the completing lane, then by position in the flattened bundle input. Thus every lane's first candidate precedes every second candidate. An additional repair preserves readiness. The first candidate exceeding the remaining compute budget waits. A candidate that cannot fit the remaining gas is skipped for this road. Reserve ordinary gas as described above. Copies, stale nonces, gaps and losing bids add no gas. Selected reconstructions consume their full signed `gas_limit` from the road budget even if the resulting envelope is dropped. Proposer estimates and incomplete bundles consume no road gas. Selected outputs are sorted by ID before normal SIP-6 ordering.
4. A rank-deficient solve waits for additional distinct rows, with at most 16 rows beyond the signed threshold. Unlike the retry rule in Definition 2, a failed commitment or fatal decode closes the ID permanently through expiry. A successful decode also closes it, even if EVM admission later fails.
5. Expiry is an Axion extension. Admissible expiry ranges from the current road through 1,000 roads ahead. Prune after processing the expiry road. Closed IDs count towards 262,144 retained IDs. Each retained row counts its symbol bytes, four index bytes and 32 lane bytes towards 256 MiB. When full, at most 128 KiB of already verified bundle input per road can temporarily finish existing entries. Temporary rows participate in normal scheduling, never persist and are discarded if the solve cannot run or lacks rank.

Each expiry height can hold at most 8,192 transaction and symbol rows combined, plus up to 512 index pages. Closing an ID releases its symbol slots and keeps its transaction row charged until expiry. The temporary completion allowance also applies at this limit. Restore reconstructs the counts and rejects overfull checkpoints.

## PIVOT-K and repair rounds

The [Sedna mechanism design paper](https://arxiv.org/abs/2603.17614v1) describes the payout rule in §5 and the sender ratchet in §7. For a successful decode, count the first `K = decode_threshold` distinct symbols in finalized resolution order. Each counts once for the lane that first supplied it. Include temporary completion rows at capacity, up to the same threshold. Further repair rows do not change the prefix. The accumulator reports each lane's share count and its provisional allocation of `shares × floor(bounty / K)`. The remainder stays unallocated. A bounty below `K` yields no payout entries.

**The declared bounty is unfunded.** Neither the accumulator nor the fee journal reserves or transfers it. Settlement must check the allocations against a separately reserved balance before crediting any lane (`TODO(sedna-fees)`).

Quote the bid before signing or funding. For a fixed number of symbols per lane, use `SendParams::minimum_fee_per_byte`. If repairs can change that count, pass all planned repair sizes to `SendParams::minimum_fee_per_byte_with_repairs`. It includes the initial bundle and returns the largest required bid at the supplied base fee. If any size exceeds its cap, choose a different plan. Changing the bid later changes the transaction ID and fee address.

Use one `SenderRatchet` per transaction. Keep the payload, signing key, salt and signed header fields unchanged across calls to `build_round`. Keep the issued bundles for each round. Once that slot finalizes, call `observe_finalized` once with the issued bundles and the accepted (proposing lane, wire bytes) pairs for that slot. A previous round's bundle from the same lane does not redeem the new ticket. The strict ratchet excludes a lane on its first missed contact. With jitter tolerance, a matching redemption clears consecutive misses.

## Checkpoints and AppHash

Keys below are logical keys under the `sedna/` store. Slashes shown between fields below denote concatenation only when part of a quoted prefix. Integer fields use big-endian encoding.

| Key components | Value |
| --- | --- |
| `activation` | ASCII `sedna-height-v4` followed by the first active road, u64. Genesis and local store fingerprints use the same marker. Restore rejects height-only, v2 and v3 markers. |
| `index/` + expiry u64 + page u64 | Up to 16 concatenated 32-byte IDs in insertion order. Pages start at zero. |
| `tx/` + ID | Tag 0 alone for closed. Tag 1 for pending or tag 2 for deferred, followed for tag 2 only by ready road u64, lane turn u32 and position u32. Both live tags then carry the 81-byte pre-header (ending in the u64 bounty), 32-byte commitment and u16 slot count. |
| `sym/` + ID + slot u16 | Symbol index u32, 32-byte contributing lane key, then the symbol bytes. Slots start at zero in arrival order. |

A checkpoint contains the applied head only. Append writes only new slots and changed metadata. Closure deletes persisted slots, expiry also deletes metadata and expiry pages. Reconnect reconstructs the queue and byte charges against one applied height and tip. Discard speculative changes when disconnecting.

The full state lattice includes the Sedna rows. The EVM lattice excludes the Sedna store. The block update delta (BUD) commits to physical writes and deletions in key order, including deletion of an absent key. An ID first retained and expired in the same road can therefore change the BUD and AppHash without changing the final state lattice, **holding the fee transfers and all other writes fixed**. Never discard such deletions during replay. Ordinary fee transfers affect the EVM state as well.
