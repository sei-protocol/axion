# Materialising an EVM diff

Giga previously turned final engine changes into ordered logical writes,
then passed the writes through the generic FlatKV staging path. That path
looked up the old rows again and grouped the account fields by physical key.

`plan_cut_staged` now returns both outputs. A worker reads an account, its
code and the affected slots from the same view that execution used. It
keeps the original row for the lattice delta and BUD, and emits the
replacement at the block height alongside the logical writes. A row
returned by value from a backing store moves into the pending change.
An updated resident row now shares its previous value with the plan.

## Why the orders agree

The engine has already reduced the block to a map of final account changes
and a map of slots for each address. These maps give each address and slot
one position. Fixed-width big-endian slot keys preserve numerical order.
Workers process contiguous ranges, and the final merge preserves their
order within each prefix.

| Output | Key order |
| --- | --- |
| Logical EVM writes | Storage, code, code hash, nonce, balance |
| Physical FlatKV rows | Storage, code, account |

An account row starts with its stored fields. Only changed fields are
overwritten. A balance seen through the missing-account rule participates
in the comparison, but cannot appear in the stored row just because a nonce
changed. A reset adds implicit zeroes only for slots absent from the final
slot map. Explicit restorations and no-ops retain their old semantics.

The generic path remains available for arbitrary writes. When an upgrade
appends clears, Giga restages the complete ordered write list against the
original view so the clear wins even if the EVM just wrote the same slot.
The cursor is still deferred to sealing. Revision checks, apply order,
receipt generation and commitment formats are unchanged.

## Measurements

Reference tree from [1868bf6](https://github.com/sei-protocol/axion/commit/1868bf6fd73433024105e2835695c4e047647edd).
Rust 1.101.0, release builds, nine available logical CPUs and eight Rayon
workers. These are local replays on a shared host.

### Isolated materialisation

Both sides use the new diff traversal. The split path produces logical
writes and calls `View::stage`. The fused path calls `diff_staged`. This
isolates the effect of fusing the two passes. Each pair checks all logical
writes and every old and new row outside the timer. Times are the median
of four run medians, with 40 alternating pairs per run after four warmups.
Each account changes its nonce and balance. Half the slots already exist.

| Engine changes | Split µs | Fused µs | Time saved | Wins / pairs |
| --- | ---: | ---: | ---: | ---: |
| 1,000 accounts | 789 | 315 | 60.0% | 160 / 160 |
| 4 accounts × 1,024 slots | 1,055 | 834 | 20.9% | 140 / 160 |
| 500 accounts × 4 slots | 789 | 382 | 51.6% | 157 / 160 |

For the mixed case the backing-store regression test counts 5,500 point
reads on the split path and 3,000 on the fused path. Both read each
account, code row and slot. The split path then rereads 500 account rows
and 2,000 slots. This is a count of calls to the backing store. It does
not measure disk I/O. Keeping parallel slot batches separate until the
final merge also avoids copying them through a temporary per-contract
buffer.

### Signed roads

The [stage harness](../axion-giga/examples/frontier/stages.py) alternated
which build went first on each road and pass. Roads contained 500 signed
transactions. Mixed uses mode 51 over holdout, Zipf and tail, four passes.
Stock uses BlockSTM over native transfers and three ERC-20 schedules, two
passes. All 768 road pairs agreed on counts, gas and the application,
legacy, state, receipt and BUD hashes.

| Workload | Interval | Before s | After s | Elapsed change | Wins / pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| Mixed | Engine return to plan completion | 0.886 | 0.584 | −34.1% | 419 / 448 |
| Mixed | Entire plan | 3.599 | 3.350 | −6.9% | 315 / 448 |
| Mixed | Decode through apply | 6.698 | 6.369 | −4.9% | 292 / 448 |
| Stock | Engine return to plan completion | 0.331 | 0.182 | −45.1% | 310 / 320 |
| Stock | Entire plan | 1.182 | 1.096 | −7.3% | 234 / 320 |
| Stock | Decode through apply | 3.010 | 3.015 | +0.15% | 231 / 320 |

The interval after engine return includes fees, receipts and other work.
The three rows per workload are nested. The mixed replay took less time in
each pass. The stock replay had one faster and one slower pass, with
little aggregate movement. Differences outside the changed stage include
scheduler and host noise.

### Follower replay

The follower harness runs the real worker pools, overlaps decoding with
planning and sealing, and applies the pending rows. It supplies prefetched
signed input and checks each road against sequential execution. Each pass used
56,000 mixed transactions per build, with an empty sender cache. We ran four pairs
with the system allocator. We doubled the mimalloc run to eight pairs
after a single pair accounted for 79% of the saving in the first four.
The table reports total seconds for each run. Planning overlaps with
sealing. Timings exclude network, consensus and durable storage. Compare
builds within each allocator run. The runs used the same shared machine
at different times.

| Allocator | Interval | Before s | After s |
| --- | --- | ---: | ---: |
| System | Plan | 5.932 | 5.574 |
| System | Seal | 2.686 | 2.878 |
| System | Apply | 0.386 | 0.529 |
| System | Wall | 6.475 | 6.304 |
| mimalloc | Plan | 11.214 | 11.032 |
| mimalloc | Seal | 5.165 | 5.608 |
| mimalloc | Apply | 0.799 | 0.793 |
| mimalloc | Wall | 12.320 | 12.150 |

The system build saved 2.7% across four pairs and won three. Apply took
37% longer in aggregate. The mimalloc build saved 1.4% across eight pairs
and won five. Its first four pairs saved 7.6% and the next four took 5.4%
longer. Dropping just the largest win would reverse the aggregate result.
The end-to-end follower gain is inconclusive.

Sealing took longer in all eight mimalloc pairs, up 8.6% overall, even
though the stage harness measured lower seal time on mixed workloads.
The time the sealer spent waiting for the next plan fell from 5.169 to
4.576 seconds. Follow-up measurements should isolate the work done on
pending rows while the next plan runs. All 872 eligible successors were
ready on both builds, so waiting for decoded input cannot explain this
difference.

## Compact follower staging

A follower needs ordered logical writes for the legacy cursor, but drops
them after apply. `plan_for_follow` keeps the physical rows and three flags
per changed account. The flags identify which of balance, nonce and code
hash the diff emitted. The cursor reads the keys and values directly from
the pending rows. `apply_for_follow` consumes those rows and returns
`Executed<()>`. Successor plans inherit this mode through both the ordinary
and weighted participation paths.

The owned interfaces remain available. `plan` and `plan_cut_staged` still
build logical writes during the diff. Passing a compact plan to public
`apply` expands it first. The follower calls the matching compact apply path.

### Recovering the writes

Removing the store and kind prefixes leaves the logical key suffix for
each row. Storage and code values follow the height header. The three
account fields share one physical row. For each kind, selecting the
changed fields from that ordered sequence preserves the logical key
order. A missing account can have a synthetic opening balance, so the
same physical nonce row can represent either a balance deletion or no
balance write. The flags distinguish these cases even when both the old
and new physical rows are absent.

The epoch registry can sort before the EVM range. Other metadata can
sort after it. The compact view finds the start of that range after all
metadata is staged. It rejects extensions in the EVM namespace. Staking
and governance reads look up the pending slot before consulting the
pre-state, distinguishing a deletion from a miss. If a protocol upgrade
adds clears, the plan expands the ordered writes and replays them with
the clears appended. This preserves both writes to a repeated slot in
the legacy cursor and the final value in the physical row.

Workers fill preallocated ranges of batches. At apply, each shard gets
space for its actual row count, avoiding repeated copies during vector
growth. This last change also applies to owned plans. In isolation it
cut median apply time by 6.6% over 400 pairs (239 wins).

### Allocation counts

We repeated the [receipt and staging probes](../axion-executor/README.md#allocation-and-timing-probes)
on five signed fixtures, 40 roads of 500 calls per fixture. Each cell is
the median per road during state staging. The allocator counted requests
and requested bytes, including reallocations. The probe separated receipt
and staging work to attribute the counts. Peak memory was not measured.

| Workload | Requests before | After | kB before | After |
| --- | ---: | ---: | ---: | ---: |
| `flow-zipf` | 14,331 | 7,595 | 1,642 | 990 |
| `flow-tail` | 14,364 | 7,629 | 1,651 | 997 |
| `erc20-disjoint` | 7,358 | 3,669 | 858 | 497 |
| `clob-8` | 8,383 | 3,950 | 1,031 | 599 |
| `transfer-one` | 5,891 | 2,761 | 673 | 384 |

Across 100,000 calls the number of staging allocations fell from
2,001,309 to 1,016,212 (−49.2%). Requested bytes fell from 232.60 MB
to 137.66 MB (−40.8%). A separate run with normal overlap saw staging
finish after receipts on 177 of 200 roads, down from 181. Both builds
still retain the old and new row contents for sealing.

### Signed output checks

With the sequential reference using owned writes, the compact plans
matched every logical write, receipt, transaction position, refusal and
gas total. We checked 556,000 signed transactions across 28 schedules
on the default engine and another 56,000 on research mode 51. The two
builds also matched all five digests. Both reported 97 discarded opening
calls, zero reruns and zero fallbacks. The VM implementation is unchanged.

Tests cover a synthetic balance deletion with no physical value, a reset
beside an unchanged slot, metadata ordering, successors planned before
apply and replay through a protocol upgrade.

### Paired timings

In the stage harness, compact planning cut median time after the engine
by 12.2% (273 wins in 400 pairs). The median after matching opposite
launch orders was −11.9%. Total time in this interval fell from 371 to
320 ms. Here the harness deliberately asks for owned writes at apply to
check their contents. That extra conversion raised median apply time
by 69.8% and whole-road time by 1.1%.

| Workload | Pairs | Post-engine time | Wins |
| --- | ---: | ---: | ---: |
| `flow-zipf` | 80 | −14.5% | 66 |
| `flow-tail` | 80 | −11.8% | 52 |
| `erc20-disjoint` | 80 | −6.9% | 45 |
| `clob-8` | 80 | −15.7% | 58 |
| `transfer-one` | 80 | −10.2% | 52 |

Each follower pair replays 40 consecutive roads of 500 calls. Other
planning is plan time outside the engine. Planning, sealing and
decoding overlap. The percentages are median paired changes in elapsed
time, so a negative value means less time.

#### All senders cached

| Workload | Pairs | Other planning | Seal | Apply | Wall | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 32 | +1.4% | −5.6% | −5.2% | −4.9% | 17 |
| `flow-tail` | 32 | −1.1% | −17.1% | −10.7% | −5.4% | 18 |
| `erc20-disjoint` | 32 | −3.8% | −6.5% | −4.0% | −5.7% | 18 |
| `clob-8` | 32 | −2.3% | −4.4% | −6.1% | −4.3% | 17 |
| `transfer-one` | 32 | −8.8% | −7.0% | −11.5% | −12.7% | 25 |
| All | 160 | −4.5% | −7.5% | −9.3% | −6.4% | 95 |

Median wall time fell 7.7% in the first 80 pairs and 5.8% in the next
80. Across both runs, total time fell from 64.180 to 60.490 seconds.
The reference stalled 21 times and the candidate 20 times over 6,240
eligible successors per build.

The size of the gain depends on how the pairs are combined. Matching
opposite launch orders by workload and pass gave a median wall change
of −1.5%, compared with −6.4% across individual pairs. The corresponding
changes for apply were −8.6% and −9.3%. Even the unchanged engine took
3.8% less time at the individual-pair median. The allocation counts and
apply timings are more convincing than a precise follower speedup.

#### Cold sender recovery

| Workload | Pairs | Other planning | Seal | Apply | Wall | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 8 | +11.7% | +1.0% | −5.1% | +0.7% | 3 |
| `flow-tail` | 8 | −4.5% | −12.2% | −27.9% | −10.7% | 7 |
| `erc20-disjoint` | 8 | +12.1% | +3.8% | +0.1% | +6.1% | 3 |
| `clob-8` | 8 | −4.0% | +7.1% | +1.8% | +0.7% | 4 |
| `transfer-one` | 8 | −8.4% | −10.6% | +2.9% | +8.2% | 3 |
| All | 40 | −2.9% | −3.6% | −5.1% | +0.3% | 20 |

The candidate won exactly half the cold pairs. Median elapsed time
rose 0.3%. Input stalls increased from five to nine over 1,560 eligible
successors per build. Total elapsed time fell from 29.463 to 27.771
seconds but varied widely between runs. Both builds had eight-book
runs near 3.9 seconds in the first order and none over a second in the
second order. No samples were excluded. We cannot establish an
end-to-end improvement with cold sender recovery.

### Checking and reproducing the comparison

The reference was `c3dbe1f` and the candidate was `3e9a3f0`. Use the
[same fixtures and setup](../axion-executor/README.md#reproducing-the-comparison)
with Rust 1.101.0, eight workers per pool and mimalloc. Nine logical CPUs
were available. Tests ran locally on signed inputs. Network, consensus
and durable storage delays are outside the replay.

For the stage harness use `FOLLOW_PLAN=1` on the candidate. This chooses
the follower planner only in the paired lanes. The untimed sequential
reference keeps the ordinary planner. Both use public apply so the harness
can check every logical write, receipt and rejection in addition to the
five hashes, gas and receipt count checked across revisions. This also
charges the candidate for expanding the writes. Use the stage comparison
only for the time from engine return to plan completion. For the actual
end-to-end effect use the pipeline replay, which omits expansion.

Run the following with the [stage helper](../axion-blockstm/README.md#reproduction),
then swap binaries and reverse fixture order for a second pass.

```sh
export FOLLOW_PLAN=1
run_pair staging 1 flow-zipf flow-tail erc20-disjoint clob-8 transfer-one
```

For separate correctness runs, also set `CHECK_OUTPUT=1`. Run the 26
schedules and two shuffled orders in the [queue comparison](../axion-blockstm/README.md#replaying-short-and-skewed-queues)
under arm 1 and repeat the three mixed flows on arm 51. For allocation
counts, use the [diagnostic method](../axion-executor/README.md#reproducing-the-comparison)
with `plan_for_follow` on the candidate.

For follower timings use the [paired pipeline driver](../axion-pipeline/bench/README.md#time-inside-the-engine)
and the five fixtures above. Use `AXION_FOLLOW_ENGINE_TIME=1`, `ROAD=500`
and `ENGINE=1`. Run `PROFILES=100 PASSES=8` and `PROFILES=0 PASSES=4`,
reversing both fixture and binary order for a second run of each.
Repeat the full cached comparison once. Restore the build labels
before pooling. Measure the median of
`100 * (candidate / reference - 1)` across matched pairs. For an
order-balanced estimate, pair the two launch orders by fixture and pass
within each repeat. Take the geometric mean of the two ratios in each
group, then the median over groups.

## Sharing physical rows

Staging used to copy the old value of every resident row it updated.
That let the parent apply while its child was waiting to seal. The child
now keeps references to just the key and old value it needs.
Each replacement has a separate immutable value with its own height
header. The old header is part of the lattice input and determines
the previous modification height in the BUD leaf.

A lookup in a pending block, a current shard or a frozen layer borrows
the key and row. Only emitted changes acquire references. A found key
with no value masks older layers, including when a parent deletes a
slot and its child recreates it. Reads through the redb snapshot cache
or the changelog share the value. They still allocate a key when staging.
A backing that implements only `Rows::get` moves the returned value into
a shared handle.

After the parent applies, its new row can move into a frozen layer.
Releasing that layer leaves the child's old value intact. The child
holds no reference to the layer. Saves, cache eviction and replacement
of a changelog row cannot alter previously returned bytes. The redb
cache charges two extra machine words per entry against its existing
byte budget. Read-ahead and admission use the same shared read interface.

`Pending::shared_changes` supplies the compact cursor, seal, proof and
admission paths. The original `Pending::changes` interface materialises
an owned copy on first use and retains it for that plan. The save format,
row encoding and revision checks are unchanged.

### Allocations and elapsed time

We compared the row changes in `6b797af` with `d9496f2` using the
[compact staging setup](#checking-and-reproducing-the-comparison).
Both builds used `FOLLOW_PLAN=1` for the paired stage runs and
`plan_for_follow` for the allocation probe. The candidate also reserves
space for one account change and field mask per address in each parallel
batch. The table shows median allocation requests and decimal kB requested
during staging per 500 calls, over 40 roads per fixture.

| Workload | Requests before | After | kB before | After |
| --- | ---: | ---: | ---: | ---: |
| `flow-zipf` | 7,595 | 6,012 | 990 | 559 |
| `flow-tail` | 7,629 | 6,014 | 997 | 560 |
| `erc20-disjoint` | 3,669 | 2,572 | 497 | 261 |
| `clob-8` | 3,950 | 4,280 | 599 | 395 |
| `transfer-one` | 2,761 | 2,570 | 384 | 213 |

Across 100,000 calls the probe counted 857,492 requests (−15.6%) and
79.41 MB (−42.3%), previously 1,016,212 and 137.66 MB. A fresh row has
no prior key or value to reuse and its reference count costs an extra
allocation. On `clob-8` the number of requests rose despite the smaller
buffers. With receipt processing running concurrently, staging finished
later on 157 of 200 roads, previously 177.

Over 400 paired roads in opposite launch orders, median time from engine
return through planning fell 2.0% (217 wins). Median seal time rose 4.1%
and apply time fell 15.7% (284 wins). Both builds expanded logical writes
at apply for inspection. Median whole-road time rose 0.5%.

### Follower replay

The follower consumes the shared rows without expanding writes. We
replayed the five fixtures once in each launch order with eight passes
per order for cached senders and four for cold recovery. Each pair covers
20,000 calls over 40 roads. The table gives median paired changes. A
negative number means less elapsed time.

| Sender cache | Pairs | Plan outside VM | Seal | Apply | Wall | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full | 80 | +4.5% | −5.3% | −11.9% | −6.3% | 46 |
| Empty | 40 | −2.2% | +5.7% | −7.5% | +3.8% | 16 |

Apply improved in both launch orders for both profiles. Wall time was
less consistent. The median wall change for cached senders was −9.5%
in the first order and −1.5% in the reverse order. For cold recovery
the medians were +4.1% and +3.6%. Total cold time was 44.37 seconds
for each build. Matching opposite orders and taking the median of the
geometric means gave −8.8% cached and +1.3% cold. Engine time alone
moved by −4.8% and +17.0% at the individual-pair median. The experiment
supports lower allocation traffic and faster apply. It does not establish
a general throughput gain.

This replay uses in-memory genesis and excludes networking and durable
storage. It measures the physical row and staging changes, without the
subsequent read-ahead, admission base lookup and changelog changes.

### Live memory after apply

The shared handles also cost space. We counted live requested heap bytes
with a temporary global allocator in a single-worker release example.
These numbers exclude allocator metadata, fragmentation and stack space.
They are separate measurements from the cumulative staging counts above.

| 100,000 rows | Accounts before | After | Slots before | After |
| --- | ---: | ---: | ---: | ---: |
| In memory, no base | 18.14 MB | 19.39 MB | 20.54 MB | 21.79 MB |
| Fresh rows over an empty base | 25.53 MB | 22.81 MB | 31.13 MB | 25.21 MB |
| Additional pending rewrite | 21.10 MB | 12.90 MB | 22.70 MB | 12.10 MB |

With no base, the smaller map entries did not fully pay for the reference
counts. With a base, the fresh-key set now shares each key with the row map.
Overwriting existing rows kept fewer extra bytes in both configurations.

To repeat, wrap the system allocator with a counter of live layout bytes.
Use one Rayon worker and warm it up with 100 writes. Build one logical
balance or storage write per address in advance. Use addresses with twelve
leading bytes of 7 and an eight-byte big-endian suffix from 1 to 100,000.
Use a 32-byte slot filled with 1 and values filled with 8. Start with
`FlatState::new()`, optionally rebased on empty `flat::Entries`. Measure
the change in live bytes across `apply(1, writes)`, then the additional
bytes while retaining `view().stage(2, ...)` with the same writes in
store `evm`. The latter uses generic staging so the new version header
is emitted even when the logical value is unchanged. Do not materialise
the owned compatibility slice during this measurement.

### Checking signed output and saved state

The lifetime regression stages a successor across a parent overwrite,
a deletion and an untouched slot. It applies the parent after a rebase,
releases the frozen layer before hashing the child and compares the
checksum and rows with serial apply. Storage tests retain a row across
changelog replacement and snapshot supersession. The prefetch test
fails if it requests an owned copy.

With `STORE=1 KNOWN=1 ROAD=10`, run `bench::follow_bench` on
`flow-tail` and `transfer-one` under the same pipeline features. Each
fixture ran through 2,000 roads per build, crossing the 1,000-road save
interval. Both builds reported the same 16 hex digits of the final app
hash on each fixture. This is a persistence smoke test.

With `CHECK_OUTPUT=1`, both compact builds matched their sequential
references on 556,000 signed transactions across 28 schedules and
56,000 more on mode 51. The app, legacy, state, receipt and BUD hashes
matched across revisions on all 1,224 roads. Each build reported 97
discarded opening calls, zero reruns and zero fallbacks. Sharing rows
does not change which calls the VM executes.

### Smaller row handles and frozen keys

The first shared layout above used a two-word key handle. Every pending
change had four words, even when both values were absent. We now store
the key length alongside its immutable bytes. The key, old value and new
value each take one word. On a 64-bit build the descriptor falls from
32 to 24 bytes. Comparing just the bytes preserves the same ordering for
physical writes, borrowed lookups and prefix scans, including when a
57-byte storage key precedes a 25-byte account key.

Keys and values need only strong references. The layer itself still
supports weak references. A child staging over a frozen layer borrows a
resident key even for a tombstone, and retains it only on an emitted
change. The tombstone still hides the backing row. A miss still searches
the next layer. The child can outlive the layer without keeping it alive.

The changelog now receives a frozen layer through `Store::save_layer`.
It syncs history, appends the same row bytes, syncs the shard logs and
commits the tip before installing values in memory. The index takes a
reference to each replacement in place of cloning its byte buffer under
the shard lock. Keys are still copied. Redb streams the existing borrowed
change iterator. The ordinary `Store::save` interface remains available.

#### Memory per 100,000 rows

The baseline is `bce6450`, the shared layout measured above. The
candidate is `3679493`, including the frozen lookup in `f270015`. We repeated
the [single-worker test](#live-memory-after-apply), also freezing the
state and staging the same rewrite on the frozen layer. The last two
rows measure additional live heap requests in MB. Drop the first plan
before freezing, and exclude the freeze itself from the second delta.

| Scenario | Accounts before | After | Slots before | After |
| --- | ---: | ---: | ---: | ---: |
| In memory, no base | 19.39 | 17.12 | 21.79 | 19.52 |
| Fresh rows over an empty base | 22.81 | 19.08 | 25.21 | 21.48 |
| Pending rewrite, resident | 12.90 | 11.30 | 12.10 | 10.50 |
| Pending rewrite, frozen | 17.70 | 11.30 | 20.10 | 10.50 |

For a resident rewrite the descriptor saves eight bytes and the new
value saves one eight-byte weak count. The old row is already live.
For a frozen rewrite the new plan also avoids allocating a key. This
does not remove the allocation for the replacement value or its buffer.
The probe excludes allocator metadata, fragmentation and stack space.

#### Checking signed inputs and follower time

We tested the smaller handles against `bce6450` on in-memory genesis,
before adding the frozen lookup and changelog changes.
The signed checks use the same 28 schedules and 556,000 inputs as above
and 56,000 more on mode 51. With `FOLLOW_PLAN=1 CHECK_OUTPUT=1` both
executables matched their serial references. All five hashes, gas and
receipt counts agreed across builds on 1,224 roads. Each build discarded
97 opening calls with zero validation aborts, blocked attempts or restarts.

The follower comparison used the same five fixtures and mimalloc setup
as the [earlier replay](#follower-replay). For each build order we ran
four passes per fixture with cached senders and two with cold recovery.
The second order reversed both binaries and fixtures. Each pair covered
20,000 calls over 40 roads. We kept every sample and report median
paired changes in elapsed time.

| Sender cache | Pairs | Apply | Wall | Wall wins | Wall first order | Wall reverse order |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full | 40 | +2.5% | −2.7% | 22 | −13.3% | +7.6% |
| Empty | 20 | +1.0% | −4.1% | 12 | −5.0% | +4.4% |

Both wall medians changed sign with launch order. Summed cold wall
time rose from 15.86 to 22.77 seconds. These runs show no consistent
throughput gain. They exclude saving and therefore measure neither
borrowing keys from a frozen layer nor retaining changelog values.

The changelog regression saves two successive layers through the split store.
It compares the tip and every shard log byte for byte with the original
writer, checks identity of the retained values and releases both frozen
layers. After overwriting one slot and deleting the other, it checks the
old bytes and reopens the store. A separate redb smoke test with
`STORE=1 KNOWN=1 ROAD=10` on `flow-tail` and `transfer-one` crossed the
save interval. Each build ran 2,000 roads per fixture and returned the
same displayed 16 hex digits of the final app hash.

## Routing rows during sealing

A pending plan keeps its changes in physical key order so the next
road can read them and the sealer can hash them. Computing the lattice
delta now also records each key's destination among the 64 state
shards. This costs one byte per row until apply. The previous
implementation allocated the same buffer during apply and ran a
separate parallel pass to fill it. Empty plans and one-row cursor
updates need no buffer.

Every changed key gets a destination, including rows whose values
compare equal. Applying the plan counts each shard's rows, allocates
each bucket once and moves the original row handles into it in key
order. It groups adjacent shards into tasks targeting about 256 rows
on average. Uneven shard occupancy can change the work per task.
The shard function, backing-store tombstones and revision rules are
unchanged.

If the caller skips sealing, apply computes the same data on demand.
Extending a plan with more rows discards the cached destinations and
delta together. Extending it with no writes keeps both and still
issues a new revision. The tests compare sealed, unsealed and single-row
application on resident and backed states.

## Resident account lookups

An account row uses a 25-byte address key with the physical nonce
prefix. Each shard now stores those keys in a hash map. The ordered
map holds the remaining rows, including storage, code and metadata.
Both maps own the same kinds of shared handles as before. No key is
stored in both maps. The hash and equality of a shared key use its
bytes, so a borrowed slice finds the original allocation.

An account deletion still follows the existing rules for fresh rows
and base tombstones. A pending change takes precedence over either
map. A miss in the resident layer can still read a frozen layer or
another backing store. This change only accelerates the in-memory
portion of that path.

A storage or code prefix excludes the account map entirely. Prefixes
that can include accounts scan its buckets, which may be expensive
for a narrow address prefix or after substantial churn. A layer
collects the combined rows in key order. On save we sort references
to the accounts in one shard at a time and merge them with ordered
rows by the full physical key. Miscellaneous keys can fall between
two accounts. Deleted keys still follow written keys within each
shard.

### Lookup and save costs

The [account benchmark](resident-accounts.csv) uses 32,768 different
addresses with one nonce each. It reads them in the same order before
and after freezing the state, checks the nonce sum and walks all
shared changes. The final timer covers ordered traversal only. Disk
writes, serialisation and syncing are outside it.

| Operation, ms per 32,768 rows | Ordered tree | Split layout |
| --- | ---: | ---: |
| Read resident nonces | 6.63 | 3.03 |
| Read through the frozen layer | 7.50 | 6.01 |
| Enumerate one layer for saving | 0.18 | 2.72 |

The table shows medians of six process medians per build. The median
of paired time reductions was 54.44% for resident reads and 30.11%
for frozen reads. The candidate had one slow frozen read run at
29.81 ms. Ordered traversal became more expensive in every pair.
The [concurrent follower measurements](../axion-pipeline/bench/README.md#resident-account-rows-and-follower-scheduling)
use signed transactions and include apply. Neither experiment measures
the total cost of keeping a persistent node up to date.

For the baseline use `3734817` with the same ignored benchmark in
`src/materialise.rs`. Alternate the two release test binaries for
six pairs, reversing which runs first on each pair. The CSV retains
all 12 iterations of every launch. Exclude iterations 0 and 1 before
taking the process median.

```sh
cargo test --release --locked -p axion-flat-state --lib \
  materialise::resident_accounts -- --exact --ignored --nocapture --test-threads=1
```

## Reproduce

From the repository root use the signed fixtures described in the
[frontier README](../axion-giga/examples/frontier/README.md). Set `LOADS`
to their parent directory. Build the reference outside the working tree.

```sh
set -eu
export RAYON_NUM_THREADS=8
base=1868bf6fd73433024105e2835695c4e047647edd
ref=$(mktemp -d)
git archive "$base" | tar -xf - -C "$ref"
lab=crates/axion-giga/examples/frontier
mixed="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
stock="$LOADS/transfer,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/erc20-transfer"
for round in 1 2 3 4; do
    cargo test --release --locked -p axion-flat-state --lib materialise::compare \
        -- --exact --ignored --nocapture
done
for dir in "$ref" .; do
    (cd "$dir" && cargo build --release --locked --target-dir target \
        -p axion-giga --features pq,exact-repair --example frontier)
done
bin=target/release/examples/frontier
unset CHECK_OUTPUT RECOVERY_ONLY
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$mixed" 20000 500 8 4 51 > target/mixed.csv
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$stock" 20000 500 8 2 1 > target/stock.csv
python3 "$lab/stages_report.py" target/mixed.csv
python3 "$lab/stages_report.py" target/stock.csv
```

For the [overlapped replay](../axion-pipeline/bench/README.md), use
`PROFILES=0 PASSES=1 ENGINE=51 ROAD=500` with eight workers in each pool.
Run four pairs of processes over the mixed fixtures, reversing the build
order each time. Use `overlap.py` with all log paths from one build and one
allocator at a time. The stage harness and Axion binary use mimalloc.
The default pipeline test uses the system allocator.

For the allocator sensitivity check, work in two disposable checkouts of
the revisions being compared. Apply the same two test-only changes to each
checkout before rebuilding the test binaries. Add `mimalloc = "=0.1.52"`
under `[dev-dependencies]` in `crates/axion-pipeline/Cargo.toml` and append
the following to `crates/axion-pipeline/src/bench/overlap.rs`.

```rust
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;
```

Refresh the workspace lockfile with `cargo metadata --format-version 1`.
The only lockfile change should add the existing mimalloc package to the
pipeline dependency list. Run eight alternating pairs for this comparison.
These allocator changes were confined to the comparison builds.
