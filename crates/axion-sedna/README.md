# Sedna consensus rules in Axion

This describes the feature-gated implementation of [Sedna](https://arxiv.org/abs/2512.17045v2). An absent `sedna_height` keeps it off. Build with `--features sedna` when `sedna_height` is set. If the SIP-5 registry is active, every validator also needs `pq`, so build with `--features pq,sedna`.

V9 reduces the minimum width used to schedule prefix reconstruction from 1,024 to 768 bytes. This changes which payloads can execute together. Use a fresh V9 test chain with the same build on all validators. The activation marker changes genesis and local store fingerprints only on networks with a configured Sedna activation height. Earlier experimental checkpoints are incompatible. The V8 round signatures, direct signatures, transaction IDs and symbol codec keep their previous formats. The activation and wire fixtures are in `crates/axion-conformance/tests/sedna/`.

The intended privacy benefit is probabilistic. Whether a validator sees enough symbols to reconstruct early depends on which full lane blocks it receives and when. The f+1 availability threshold is a minimum voting weight. It places no upper bound on how many validators receive a block. Axion subscribes to connected peers’ lanes, so broad connectivity can greatly reduce this benefit.

## Execution fees and spam exposure

Sign each transaction as for ordinary submission, including the complete ML-DSA signature where applicable. Normal execution handles the account balance, nonce, gas charge and receipt. There is no separate Sedna payer, funding transfer, deposit lookup or shard fee. Set the legacy signed `fee_per_byte` field to zero. A nonzero value still contributes to the ID. It buys no priority and triggers no debit. The deposit RPC has been removed.

**Shard processing is unpaid.** A sender can consume bandwidth, verification, storage and reconstruction work without producing a chargeable transaction. This includes validly signed submissions that never reach threshold, reveal inconsistent data or reconstruct unauthorized transactions. The limits below bound some of this work. They do not price it or provide economic spam protection.

## Coding one transaction or a microbatch

For one transaction, encode its signed bytes directly and set `SendParams.gas_limit` to its full gas limit. Keep it within the network transaction cap, the minimum of the road gas limit and any configured `max_gas_wanted` and `max_gas`. RPC sees only the outer reservation and cannot distinguish a singleton from a microbatch. An oversized singleton can pass admission and consume road gas capacity for reconstruction before being dropped.

For a microbatch, call `encode_microbatch` with 2 to 32 pairs of signed transaction bytes and gas reservations. Each reservation must be at least 21,000 gas and within the same transaction cap. Use their checked sum as the outer `gas_limit`. Plan against the encoded payload length and that total, then code the payload once. The complete payload must fit in 128 KiB. Use `plan_mds_with_gas`, `plan_rateless_with_gas` or `plan_rateless_compact` for explicit reservations. The convenience functions `plan_mds` and `plan_rateless` assume 21,000 gas.

The microbatch starts with `0x7d53444e01`, then a one-byte count. Each member has a big-endian u64 reservation, a big-endian u32 byte length and exactly that many signed bytes. The leading byte `0x7d` is reserved inside reconstructed payloads. Empty members, nested frames, invalid counts, trailing data, truncation, any reservation below 21,000 gas and a reservation sum different from the signed total invalidate the entire frame. The decoder releases no prefix on a framing error.

One microbatch has one Sedna ID, one commitment and one set of PIVOT-K shares. Members retain their own transaction hashes, signatures and nonces. They enter ordinary processing individually, so a failed member does not roll back its neighbors. This framing is independent of SIP-5 signature batching.

On x86-64, encoding and reconstruction select a row operation at runtime. CPUs with AVX2 and GFNI multiply 32 bytes at once. AVX2 alone uses two lookup tables per factor. Other CPUs and any trailing bytes use the scalar implementation. All paths use the same field, symbol format and reconstruction work charges.

### First-round planning and measurement

The loader uses `plan_rateless_first_round` for flexible widths without a bounty. It trims padding on a single row per lane while keeping the source count and inclusion threshold unchanged. If a smaller wire cannot carry the gas reservation or fails the decode bound, the original width stays in place. Fixed-grid, explicit-overhead and MDS plans keep their own rules.

The sender then compares one-row plans within the certified first round. It ranks them by reconstruction work with all contacted lanes present, then by lane count, wire bytes and summed lane reservation. It charges at most `K + 16` rows just as the accumulator does. By default a candidate may use up to 3% more raw bytes than the trimmed plan. Aggregate proposal gas breaks ties and has no percentage cap in the planner. Every bundle must still satisfy the proportional gas reservation and decode bounds. Neither fan-out, inclusion failure probability nor early reconstruction probability may increase. These are sender defaults. They leave the execution charge and codec unchanged. The wire allowance compares direct-signature plans. Round proofs add the bytes described below after this comparison.

For example, with 40 eligible lanes, 13 withholding lanes, a 35,374-byte payload and 2,000,000 gas, the sender selects 19 of 32 instead of 25 of 38. With all 32 lanes present each such solve costs 348,004 units, so the work budget alone allows 431 groups per road. This estimate assumes enough remaining gas and timely lane publication.

Use `plan_rateless_first_round_with_wire_budget` or the loader's `--extra-wire-percent` to choose a wire allowance from 0 to 16%. The planner chooses the recovery threshold and number of contacted lanes from the current eligible committee, omission bound, payload and reservation. A larger allowance must preserve both probability bounds achieved by the default plan. The byte allowance always uses the original trimmed plan. Lower thresholds can make earlier reconstruction possible for observers who see more lanes than the model assumes.

For a 35,374-byte payload, 2,000,000 gas, an omission bound of `floor((n - 1) / 3)` and failure target `0.0001`, the planner selects the following recovery thresholds and fan-outs.

| Eligible lanes | 3% extra wire | 6% extra wire | 16% extra wire |
| --- | --- | --- | --- |
| 5 | 4 of 5 | 3 of 4 | 3 of 4 |
| 6 | 5 of 6 | 4 of 5 | 3 of 4 |
| 7 | 5 of 7 | 5 of 7 | 4 of 6 |
| 8 | 6 of 8 | 5 of 7 | 4 of 6 |
| 10 | 7 of 10 | 6 of 9 | 5 of 8 |
| 40 | 19 of 32 | 17 of 30 | 14 of 27 |

With five eligible lanes, total bundle size rises from 45,820 to 48,456 bytes and aggregate lane reservations rise from 2,500,000 to 2,666,668 gas. The sender still pays ordinary execution fees. Different groups can sample different lanes, so a batched request can still contact all five validators.

The client prepares the pages for all lanes before dispatch. Compare the increase in `axion_sedna_incomplete_first_road_total` with that in `axion_sedna_new_payloads_total` to see how often new groups survive their first road below threshold. An ID expiring on its first road cannot carry over. `axion_sedna_deferred_payload_roads_total` counts ready groups left waiting for gas or decode work at each road end. `axion_sedna_checkpoint_symbol_bytes_total` counts newly emitted symbol values including indices and lane keys. It excludes other checkpoint records and storage overhead.

## Validator admission

When an empty Sedna queue receives its first shard, the validator can seal a partial lane block as soon as the existing road interval permits. It rechecks the queue and capacity before sealing. Further arrivals while the queue is nonempty share that wakeup. Periodic ticks still handle full blocks, retry blocked lanes and drive normal consensus work. The wakeup does not change the road interval or release a held view.

Send each bundle to its addressed validator with `sedna_sendBundle` or group several for the same validator with `sedna_sendBundles`. The latter takes one positional array of 1 to 64 hex wires, at most 1 MiB in aggregate after hex decoding. Each wire may contain up to 128 KiB. Bad request shape, count or aggregate size fails the whole request before submission. Otherwise the response contains one pair per input in order, either `[id, null]` or `[null, error]`. A malformed wire or a refused bundle does not prevent admission of the others. The ID is the coded payload ID. Admission does not guarantee inclusion or execution.

Both RPCs check the lane, expiry, transaction ID and gas limits. Strict Ed25519 verification rejects weak sender keys. Shard authentication establishes the dissemination sender and the rows it signed. Reconstruction checks the payload commitment and ordinary transaction verification checks spending authority.

### Two authentication formats

`build_bundles_from` signs the ID and each lane digest separately. `build_round_bundles_from` signs a single root for 3 to 65,535 lanes. Use a fresh tree for each repair round. Direct signatures and proofs can supply rows for the same ID across multiple roads. Every validator can verify its own bundle without receiving any other lane's rows.

1. Compute the existing ID from the canonical pre-header and payload commitment. Each leaf in caller-supplied lane order is the existing `bundle_signing_digest` over the ID, full lane key and ordered index/row pairs.
2. Repeat the last leaf to the next power of two. Each parent is `SHA256("sedna/v8/node" || left || right)`. Sign `SHA256("sedna/v8/round" || txID || count || root)` with the dissemination key. Counts and indices in this format are unsigned big-endian 16-bit integers.
3. Set bit 7 of the wire variant byte. Clear this bit before decoding the pre-header and computing the ID. Put the round signature in the header signature slot. Replace the 64-byte lane signature with the leaf count, the zero-based leaf index and exactly `ceil(log2(count))` sibling hashes, starting at the leaf. The symbol count and rows follow as before. An index at or beyond the count is invalid. With 32 lanes the path format adds 100 bytes per bundle. The entire wire must still fit 128 KiB.
4. Recompute the leaf from the received lane and rows. Fold the path from the low bit of the index upwards, placing the sibling on the left for a set bit. Derive the signed message independently for every received bundle, including cache hits. Only identical sender keys, derived messages and signatures can share a round signature check. A damaged path cannot use the result for a different root.

The live decoder can prepare lane mapping, deduplication and wire checks while the previous road applies. On shard-only roads, only retry-first reconstruction waits for the applied parent. It reads the retry index and the current nonce of each waiting sender so it can reserve gas before decoding fresh payloads. Exact repeats on the same lane share one check. For direct signatures, distinct lane bundles still require distinct lane signature checks. A validator caches up to 8,192 successful admission receipts. The cache stores fixed-size verification inputs separately from the pending bundle queue. Workers fold each proof directly from the wire and avoid allocating a separate list for a single row. They index checks by the derived message and compare all signature inputs before sharing verification. Each cache hit requires the same sender and the same signed messages and signatures. Lane, expiry, reservation and ID binding checks still apply. Replay with an empty cache produces identical payloads and checkpoint rows.

For large roads, workers can group proofs by a prefix of the transaction ID during parsing. The prefix only determines which proofs are processed together. Each worker checks the ID before hashing rows or entering the shared signature index. It can reuse its last successful ID check only when the full ID, pre-header and commitment match.

For round proofs, each worker hashes every distinct lane leaf and walks its full path. In the top six levels it can reuse a node hash when both child hashes match in order. Reusing the final message digest requires the same full ID, lane count and root. For direct signatures, workers defer row hashing until the header verifies or an admission receipt matches the sender, ID and both signatures. Reusing that receipt also requires the exact lane digest. The accumulator consumes the results in finalized order, including repeated positions.

Run `RAYON_NUM_THREADS=4 cargo test --release -p axion-sedna --test bench_compare prepare_round_proofs -- --ignored --nocapture` to time preparation separately. This measures lane indexing, parsing and proof hashing on transfer-sized payloads. Signature verification and reconstruction run outside the timer.

### Proposal selection

A validator built with both `pq` and `sedna` allows 80 MiB of transaction and evidence bytes per proposal from the configured Sedna activation height. Ordinary transactions and all evidence together stay within 64 MiB. Only envelopes starting with `0x7e` qualify for the extra space. The selector checks this tag while holding the consensus lock and leaves validation to the existing bundle checks. Before activation, or with Sedna disabled, PQ proposals keep the 64 MiB limit. `Node::set_max_road_bytes` replaces both limits with a single total, and zero disables byte limits. The existing single-block fallback still applies when no certified prefix fits.

These limits govern local proposal selection. Execution still applies the SIP-5 authorization budget after reconstruction. Gas limits, per-lane block limits and voting rules are unchanged. The log writer serializes the shared road record after the validator queues it. The bounded queue still applies backpressure if the writer falls behind. Builds with both features allow up to 96 MiB of encoded records in the decoded disk cache so a large road can serve multiple block requests.

## Gas reservation and execution order

RPC admission caps the signed outer `gas_limit` at the road gas limit. For a bundle carrying `s` symbols with signed threshold `K = decode_threshold`, the lane reserves `ceil(gas_limit × min(s, K) / K)`. This share counts against both the per-bundle cap and the lane gas quota. Shares can span several roads. Reconstruction needs the entire signed total to fit on one road, even when a single member would fit earlier.

When both queues have work, the producer alternates priority and initially limits Sedna to a quarter of the lane's gas, bytes and slots. This first plan still decides when to seal. At sealing, if the entire ordinary queue fits, the producer packs additional bundles in FIFO order until the next bundle would exceed a lane limit. A waiting ordinary batch prevents this extra fill.

V9 uses the absolute road height to decide who gets first claim on gas. Each class can use capacity left by earlier classes. A whole road can fit a single large microbatch or retry.

| Height modulo 8 | First | Second | Last |
| --- | --- | --- | --- |
| 1, 2, 3, 5, 6, 7 | Ordinary | Ready payloads | Eligible retries |
| 4 | Ready payloads | Eligible retries | Ordinary |
| 0 | Eligible retries | Ready payloads | Ordinary |

The rotation gives each Sedna class first claim once every eight roads under continuous contention. It guarantees an opportunity for the class. Individual transactions remain subject to backlog, expiry, authorization limits, competing nonces and available gas. A short expiry can end before the next turn.

On ordinary-first roads, reserve gas for ordinary transactions using SIP-6 ordering against the applied parent. Exclude transactions above the block gas limit. Classical networks count types `0x00`, `0x01`, `0x02` and `0x04`. Axion PQ counts `0x70`, `0x71`, `0x72`, `0x74` and `0x76` before SIP-5 authorization. An ordinary transaction that fails authorization later can therefore defer a ready payload. The Chapter 07 `road_gas_reservation` vectors cover both modes.

Reject a whole frame if any reservation exceeds the network transaction limit. Append the remaining reconstructed transactions after the ordinary cut, in payload ID order and then member wire order. Drop individual transactions that are malformed or exceed their own reservation. Axion PQ also drops classical reconstructed transactions. Preserve original positions when filtering. Apply SIP-5 authorization and batch rules alongside ordinary transactions before SIP-6 resolves competing nonces and orders execution. A failed authorization rejects the transaction and leaves the road valid.

On a Sedna-first road, retain SIP-6 order if the winners fit. Otherwise walk backwards through the winners, moving lower-ranked ordinary transactions to the end until the rest fit. Protect selected Sedna hashes and all their nonce predecessors, including a matching ordinary copy. If these prefixes alone exceed the limit, serve the independently executable Sedna prefixes first, then the prefixes requiring ordinary predecessors, then the overflow. Preserve SIP-6 order within each group. The engine still tries the overflow against actual gas remaining, so a transfer that reserves 42,000 gas and uses 21,000 leaves the other 21,000 available on that road. The road gas limit and execution charges are unchanged.

### When the predecessor arrives late

An ordinary transaction held by a validator becomes eligible when the applied sender nonce advances through either submission path. On receipt handoff the validator rechecks held successors against the new nonce and balance. This part is local to the validator.

After reconstruction, SIP-6 can identify a gap even for a correctly signed transaction. V9 retains the exact signed bytes of each such independent member in committed state, in fresh payload and member order. On a protected turn, a fresh member can also wait if a necessary ordinary predecessor uses up the gas it needs to run. A matching ordinary copy in the same cut does not suppress retention. A Sedna microbatch can leave just one member waiting. Members covered by a single SIP-5 batch signature cannot be retried individually.

The queue holds at most 1,024 transactions and 8 MiB of signed bytes, with at most 64 per sender and at most 64 nonces ahead of the parent. Excess entries are skipped. A transaction hash occupies at most one slot. Stale entries are removed. On each subsequent road, consider entries at the parent nonce in insertion order, including on empty roads. Reserve their individual gas limits according to the rotation above. If there is insufficient room, the transaction can wait through its signed expiry road. Each selected retry gets one attempt under the current authorization, fee, ordering and execution rules. Retries follow newly reconstructed bytes in the cut. The original ID stays closed, so no new symbols or PIVOT-K shares are needed.

## Ordering and deviations from the paper

1. Autobahn voting remains stateless. Execution drops invalid bundles after finality, which differs from the validity assumption of Lemma 1. The first verified symbol for each index wins in finalized order.
2. For source count `k`, width `w` and row count `n`, the generic charge is `G = k × n × (k + w)`. Admission still limits a solve including all 16 repair rows to 18,750,000 generic units, and each row to 256 generic units per byte including its four-byte index. A bundle reserves at most the larger of 21,000 gas and 128 times its wire length. Scheduling has 150,000,000 weighted work units per road. When `k ≤ 255` and **every** retained and temporary index is in 1 through 255, charge `min(G, n × k² + ceil(k × max(k, 8) × max(w, 768) / 2))`. The interpolator uses only the first `k` rows of data. The charge retains the matrix allowance on all rows, with floors for small solves. All other solves, including a single surplus index above 255, cost `G`. Charges apply even on commitment failure. The charge is independent of CPU features. It stays at or above 75% of the V8 charge and still bounds interpolation byte operations by twice the road budget.
3. Older ready roads have priority. Within one road, rank by zero-based completion number within the completing lane, then by position in the flattened bundle input. Thus every lane's first candidate precedes every second candidate. An additional repair preserves readiness. The first candidate exceeding the remaining compute budget waits. A candidate that cannot fit the remaining gas is skipped for this road. Reserve ordinary gas as described above. Copies, stale nonces, gaps and losing bids add no gas. Selected reconstructions consume their full signed `gas_limit` from the road budget even if the resulting envelope is dropped. Proposer estimates and incomplete bundles consume no road gas. Selected outputs are sorted by ID before normal SIP-6 ordering.
4. A rank-deficient solve waits for additional distinct rows, with at most 16 rows beyond the signed threshold. Unlike the retry rule in Definition 2, a failed commitment or fatal decode closes the ID permanently through expiry. A successful decode also closes it, even if EVM admission later fails.
5. Expiry is an Axion extension. Admissible expiry ranges from the current road through 1,000 roads ahead. Prune after processing the expiry road. Closed IDs count towards 262,144 retained IDs. Each retained row counts its symbol bytes, four index bytes and 32 lane bytes towards 256 MiB. When full, at most 128 KiB of already verified bundle input per road can temporarily finish existing entries. Temporary rows participate in normal scheduling, never persist and are discarded if the solve cannot run or lacks rank.

Each expiry height can hold at most 8,192 transaction and symbol rows combined, plus up to 512 index pages. Closing an ID releases its symbol slots and keeps its transaction row charged until expiry. The temporary completion allowance also applies at this limit. Restore reconstructs the counts and rejects overfull checkpoints.

On large roads, the accumulator can look up each ID once and combine its storage charges. It does this only if every candidate ID would fit as a new entry with its full repair allowance. Otherwise it checks capacity at each finalized position, including the temporary completion rule. In both paths the first accepted position determines expiry index order, and the position that reaches the threshold determines priority. Workers share temporary storage for short symbol rows. Only rows that remain pending get copied out of their shared pages before the road finishes.

## PIVOT-K and repair rounds

The [Sedna mechanism design paper](https://arxiv.org/abs/2603.17614v1) describes the payout rule in §5 and the sender ratchet in §7. For a successful decode, count the first `K = decode_threshold` distinct symbols in finalized resolution order. Each counts once for the lane that first supplied it. Include temporary completion rows at capacity, up to the same threshold. Further repair rows do not change the prefix. The accumulator reports each lane's share count and its provisional allocation of `shares × floor(bounty / K)`. The remainder stays unallocated. A bounty below `K` yields no payout entries.

**The declared bounty is unfunded.** The reported allocations are informational. No funds are reserved or transferred to lanes.

Use one `SenderRatchet` per coded payload. Keep the payload, signing key, salt and signed header fields unchanged across calls to `build_round`. Keep the issued bundles for each round. Once that slot finalizes, call `observe_finalized` once with the issued bundles and the accepted (proposing lane, wire bytes) pairs for that slot. A previous round's bundle from the same lane does not redeem the new ticket. The strict ratchet excludes a lane on its first missed contact. With jitter tolerance, a matching redemption clears consecutive misses.

## Checkpoints and AppHash

Keys below are logical keys under the `sedna/` store. Slashes shown between fields below denote concatenation only when part of a quoted prefix. Integer fields use big-endian encoding.

| Key components | Value |
| --- | --- |
| `activation` | ASCII `sedna-height-v9` followed by the first active road, u64. Genesis and local store fingerprints use the same marker. Restore rejects height-only, v2, v3, v4, v5, v6, v7 and v8 markers. |
| `gaps` | Concatenated 80-byte records in insertion order. Each record holds sender (20 bytes), nonce u64, expiry u64, gas reservation u64, byte length u32 and transaction hash (32 bytes). Absent when empty. |
| `gap/` + transaction hash | Exact signed bytes of one waiting member. |
| `index/` + expiry u64 + page u64 | Up to 16 concatenated 32-byte IDs in insertion order. Pages start at zero. |
| `tx/` + ID | Tag 0 alone for closed. Tag 1 for pending or tag 2 for deferred, followed for tag 2 only by ready road u64, lane turn u32 and position u32. Both live tags then carry the 81-byte pre-header (ending in the u64 bounty), 32-byte commitment and u16 slot count. |
| `sym/` + ID + slot u16 | Symbol index u32, 32-byte contributing lane key, then the symbol bytes. Slots start at zero in arrival order. |

A checkpoint contains the applied head only. Append writes only new slots and changed metadata. Closure deletes persisted slots, expiry also deletes metadata and expiry pages. Reconnect reconstructs the queue and byte charges against one applied height and tip. Discard speculative changes when disconnecting.

The full state lattice includes the Sedna rows. The EVM lattice excludes the current road's Sedna delta. The block update delta (BUD) commits to physical writes and deletions in key order, including deletion of an absent key. An ID first retained and expired in the same road can therefore change the BUD and AppHash without changing the final state lattice, holding all other writes fixed. Never discard such deletions during replay. Ordinary fee transfers affect the EVM state as well.
