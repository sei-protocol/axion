# VM execution and contention

These measurements on the Axion research branch use signed local
replays. The [follower benchmarks](../axion-pipeline/bench/README.md#shared-native-recipients)
cover payment independence and concurrent sealing. Here we isolate the
cost of execution inside Block-STM.

## Reusing immutable accounts

A revm worker keeps one contract account from its current parent state,
including the loaded bytecode. Independent payment workers use the same
entry for the recipient checked before the VM call. An absent account
stays distinct from an existing account with zero balance.

Every hit still looks for the newest writer below the transaction. An
estimate blocks the read, a completed write takes priority and the fee
collector always uses the ordinary lookup. A hit records the observed
balance, nonce and code hash for validation. A lower writer publishing
after the lookup can therefore invalidate the result. The cache cannot
outlive the worker or cross a road boundary.

The worker also compares account fields by reference. For ordinary
speculation, a new version list reserves space for one writer. Later
writers append in order, and the same sorted insertion and replacement
rule handles retries, estimates and out-of-order publication. The reverse
index still supports withdrawals.

A separate trial returned the drained journal map to revm after each
transaction. Across 480 paired roads on native and contract fixtures
the median engine time fell 1.8%, with no median wall improvement.
On 112 mixed roads the median engine time rose 3.8%. We dropped that
change.

## Execution results on `009e5d8`

Against `8eb050e`, we replayed four passes in two fixture orders with
the default Block-STM engine. Each pair compares the same 500-transaction
road. The contract suite combines `erc20-disjoint`, `erc20-shared`,
`erc20-transfer`, `clob` and `clob-shared`. The mixed suite combines
`flow-holdout`, `flow-zipf` and `flow-tail`.

| Suite | Paired roads | Engine wins | Median engine change | Median wall change | Total wall change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Contracts | 800 | 452 | −3.1% | −0.5% | −0.1% |
| Mixed | 448 | 269 | −3.3% | −1.6% | −3.0% |

These are modest engine gains. On the shared order book, both builds
fell back on every road. The median engine difference there was only
−0.4%. A separate check compared every transaction outcome to sequential
execution on 276,000 inputs across the six native, five contract and
three mixed fixtures.

To include the shared recipient change, we also compared `009e5d8`
directly to `a11f3d4` on all six native workloads. Three passes gave
120 road pairs per fixture. Median engine time fell 28.8% with one
recipient, 30.4% with 16 and 53.3% with one at the higher gas limit.
The corresponding whole-road changes were −6.4%, −3.5% and −15.1%.
The zero-value control took 1.1% longer in the engine and 3.5% longer
per road. The one-wei disjoint controls saved 5.2–7.4% in the engine.

## Where the VM spent time

In a diagnostic build of `8eb050e`, we timed the revm handler, VM calls,
publication and validation inside each worker on one pass of six signed
fixtures. Handler time represented 61–74% of the sum of worker lifetimes.
The intervals include database accesses, scheduling delays and the cost
of instrumentation. Concurrent worker intervals overlap and cannot be
read as fractions of wall time.

On the shared order book, workers started 43,578 speculative calls for
20,000 transactions. Only 12,798 produced a result for publication.
The remaining 30,780 stopped on a pending dependency. The shared ERC-20
case had 12,401 such stops in 19,402 calls. Both fixtures fell back to
sequential execution on all 40 roads. The disjoint ERC-20 and order book
controls had exactly 20,000 calls and no blocked attempts.

## Counting blocked VM calls

The original fallback checked whether aborts outnumbered half the
completed executions after a sample of 64 completions or the road
length, whichever was smaller. A VM call that hits a pending write stops
before publishing a result. It contributed to neither counter.

We keep the same minimum sample and the original rule. At a validation
failure, we also fall back if at least half a sample has aborted and
the number of blocked attempts exceeds the number of completed attempts.
A single unresolved estimate with many readers cannot by itself trigger
the new condition. These counts affect scheduling only. In both cases
the sequential engine restarts from the same parent and no speculative
writes are published to the chain.

The following comparison isolates this change against `009e5d8`.
The two shared fixtures ran for five passes, the three mixed fixtures
for four. The abort count uses the harness's `reruns` field. Percentages
are medians over paired roads.

| Workload | Roads | Original aborts | New aborts | Engine | Whole road |
| --- | ---: | ---: | ---: | ---: | ---: |
| Shared ERC-20 | 200 | 18,416 | 9,064 | −3.0% | −2.6% |
| Shared order book | 200 | 25,083 | 8,816 | −3.5% | −1.7% |
| Mixed holdout | 128 | 22,978 | 19,890 | −3.6% | −0.5% |
| Mixed Zipf | 160 | 28,400 | 29,589 | −0.9% | −2.0% |
| Mixed tail | 160 | 21,172 | 21,237 | +1.8% | +0.4% |

Both builds switched to sequential execution on every shared road.
The saving came from less wasted work before the switch. On the mixed
holdout, fallback counts were 66 and 65. Neither build fell back on
the Zipf or tail inputs. A further 320 pairs on `flow-cross`,
`flow-shift`, `mix-erc20` and `mix-clob` had a median engine change
of −1.3% and essentially unchanged total wall time. The measured
thresholds are workload dependent.

## Combined follower results

We compared `b007e95` against `a11f3d4` on identical signed inputs.
The separate correctness run matched the sequential reference on
356,000 transactions across 18 fixtures. Each of the 712 paired roads
also agreed across builds on gas, receipt counts and five hashes.
We excluded the extra correctness run from the timing data.

For each follower pair we measured the time for all 20,000 transactions
with decoding, execution, sealing and application overlapped. We used
a fresh chain per pass and eight workers in each pool. The first six
passes in each launch order yielded 12 pairs. Totals and medians for
the native payments were sensitive to long pauses, so we added ten
passes per order on all three native fixtures for both cache settings.
We pooled both runs without removing any samples. The table shows the median paired change, total
seconds for each build and how often the new build took less time.

| Fixture | Cache | Baseline (s) | New (s) | Median change | Faster |
| --- | --- | ---: | ---: | ---: | ---: |
| One recipient, 21,000 gas | Full | 7.517 | 7.005 | −12.3% | 22/32 |
| 16 recipients, 21,000 gas | Full | 5.656 | 5.624 | −9.5% | 21/32 |
| One recipient, 200,000 gas | Full | 7.753 | 7.426 | −26.0% | 25/32 |
| Shared ERC-20 | Full | 5.394 | 4.570 | −17.5% | 10/12 |
| Shared order book | Full | 14.333 | 13.774 | −3.1% | 6/12 |
| One recipient, 21,000 gas | Cold | 9.728 | 10.038 | −3.7% | 20/32 |
| 16 recipients, 21,000 gas | Cold | 10.699 | 11.018 | −0.9% | 16/32 |
| One recipient, 200,000 gas | Cold | 11.464 | 9.186 | −18.5% | 28/32 |

The cached native median changes are larger than the changes in total
elapsed time. For 16 recipients the new build won 21 of 32 pairs, yet
the total saving was only 32 ms. Treat the size of the gain cautiously.
The order book comparison split six wins apiece. The two cold 21,000-gas
fixtures had slightly lower median times but took 3.2% and 3.0% longer
in aggregate. The gain at the higher gas limit was clearer, with
28 wins in 32 cold pairs.

For the [paired follower commands](../axion-pipeline/bench/README.md#reproduction),
use the `a11f3d4` and `b007e95` mimalloc test binaries, six passes
per command and the default Block-STM engine. For full reuse use
`transfer-hub,transfer-fan,transfer-hub-wide,erc20-shared,clob-shared`.
For cold runs and the extra ten passes per command at each cache
setting use only the first three fixtures. Prefix every name with
`$LOADS/` and reverse each list when swapping the binaries. The sample
size and the variability of host scheduling limit the precision of
these estimates.

## Choosing when to speculate

A block can have a thousand identical calls to a contract and still
have no conflicts. For instance, the private order book selects storage
by sender. Different methods can also modify the same book. We use
calldata to choose what to inspect and actual storage changes to choose
a schedule. The policy has no history across blocks.

The default revm scheduler considers roads of at least 64 calls that
pass its ordinary worker, gas and size checks. Calls must have one
destination and value, 4 to 256 bytes of input and at most 2 million
declared gas each. It skips network natives, registry operations and
authorization lists. The existing wide-fee, native payment and explicit
research schedules retain their own dispatch.

1. Group calls by the first ABI word, or by the entire input if shorter.
   Check the entire road. Allocate a queue when a key first repeats,
   even if all the first 32 calls were distinct. A group of at most
   `max(3, ceil(road length / workers))` calls is short. Keep all short
   groups and the eight largest longer ones, breaking ties by first
   occurrence. Singletons stay on the ordinary ready queue.
2. If one group covers at least 60% and four of its calls occur within
   the first 12 transactions, start sequentially. Run every intervening
   transaction in order. Intersect the destination slots changed by
   those four calls. If any slot survives, continue in the same VM with
   the same gas pool, outcomes, batch checks and state cache. If the
   intersection empties, an input is rejected or the sample exceeds
   the storage bound, skip that group when seeding STM. The [private
   books](#private-books) path can reuse a disjoint opening pair.
   Otherwise discard the prefix. State and execution errors propagate.
3. With distinct senders, link short groups in transaction order. Only
   their heads can start immediately. Sampling two jobs first would
   leave at most one unclaimed job in a pair or triple. For each
   remaining long group, run its first two jobs through STM before
   starting workers. A common changed slot queues the rest in order.
   Otherwise they stay on the ordinary ready queue. Repeated senders
   retain their sender queues and skip these calldata hints.
4. For a confirmed long queue, cap workers at one plus the road length
   divided by the longest confirmed group size, rounded up. The extra
   worker allows concurrent validation. When a single long candidate
   would lower that cap and there is at least one short queue per
   configured worker, keep the full pool instead. Give the remaining
   long path priority if it still exceeds one worker's share. Immediate
   validation and dynamic waiters keep their existing precedence.

Both tests bound the storage sample at 64 entries per call. The
sequential test counts storage entries at the destination. STM samples
up to 64 written locations across accounts and declines resets. All
STM jobs, including the early pair, must pass ordinary validation. An
earlier write by another group can invalidate a sampled result. Gas
limit repair and the contention fallback still apply. A wrong prediction
can waste time but cannot certify a transaction or publish a partial
block.

For engine arm 1 in `frontier`, `action=0` now identifies direct
sequential execution. A later switch from STM has `action=1` and
`fallback=1`. The `discarded` column counts executed transactions lost
in a declined prefix or private trial. The `verified` column counts
certified suffix calls. The `reruns` column counts validation aborts.
The `retried` column counts attempts blocked on estimates.

## Wasted VM execution

The old scheduler required one group to cover a tenth of the road.
On the signed short-queue fixture, the eight largest groups contain
37 or 38 calls each. Another 200 calls form 40 pairs and 40 triples.
The old rule therefore skipped **every** 500-call road, even though
all 500 calls had another call for the same market.

Short groups now use ordering hints without a serial probe. The only
effect of a hint is to delay a first execution until an earlier call
has produced a result. The edge points forward and is consumed once.
It cannot suppress validation. If different keys alias the same slot,
STM still invalidates stale reads. A misleading key can delay useful
work if the grouped calls would have been independent.

### Measuring the extra work

`bd5bb30` adds counters to `11bf32b` without changing its schedule.
`e7d59b4` changes scheduling. The default engine reports the following
fields on arm 1 after all workers join.

| Field | Count |
| --- | --- |
| `staged` | Completed speculative STM runs, including invalidated runs |
| `reruns` | Completed runs that subsequently failed validation |
| `retried` | Interrupted attempts that encountered an unresolved earlier write |
| `discarded` | Calls lost on a declined sequential prefix or private trial |

For a successful STM road with no gas repair or refusals, the attempt
count is `staged + retried`. The excess over one run per transaction
is `reruns + retried`. Each invalidated run is already in `staged`.
An interruption can be cheaper than a full call, so a reduction in
attempts does not determine elapsed time. Sequential execution,
certified private calls and native transfer shortcuts have separate
accounting. The table does not estimate work on a restart.

On the original 26 schedules, all 1,032 paired roads covering 516,000
signed transactions matched sequential execution. The old build logged
11,914 validation aborts and 5,945 blocked attempts. Both fell to zero
in this run. Completed STM runs fell from 266,914 to 255,000. Neither
build restarted a road. Both discarded 97 opening calls on the two
blended book schedules. These counts depend on worker timing.

The same check passed another 152,000 transaction executions. We
shuffled the signed short-queue and Zipf inputs and also replayed
the original three order-flow schedules in 250- and 1,000-call roads.
These reuse signed transactions. Across all 360 additional pairs,
the candidate had zero aborts, blocked attempts or discarded calls.

### Elapsed time with eight workers

The timed runs omit the extra serial check. Changes below are
medians of candidate time divided by baseline time minus one. Each
pair has the same 500 signed calls. We alternate the two binaries,
keep all samples and repeat the main fixtures in reverse order.
Whole-road time includes decoding, planning, sealing and applying
the block. Negative changes mean less time.

| Schedule | Pairs | Old aborts | Old blocked | Median engine | Median whole road | Engine wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Short queues | 160 | 23,582 | 16,126 | −21.6% | −9.3% | 137 |
| Zipf | 160 | 7,769 | 2,187 | −10.2% | −4.4% | 115 |
| Holdout | 128 | 2,790 | 1,239 | −7.1% | −3.2% | 83 |
| Shuffled short queues | 40 | 6,172 | 3,795 | −27.9% | −14.4% | 33 |
| Shuffled Zipf | 40 | 1,982 | 577 | −9.2% | −5.5% | 30 |

The candidate had zero aborts and blocked attempts in all five rows.
On the first three rows, 212,000 of 224,000 calls used STM. The
remaining 12,000 ran directly in sequence. STM attempts fell from
265,693 to 212,000. Over the 448 pairs, median engine time fell
13.1% and median whole-road time fell 5.2%. The two shuffled rows
use one pass each.

### Controls without retries

Both builds completed the seven controls without a validation abort or
a blocked attempt. The first 560 pairs had a 1.2% higher median engine
time. We reversed the binary arguments and added 1,120 pairs. Across
all 1,680 pairs, median engine time fell 0.2% and median whole-road time
was unchanged to one decimal place. Summed times changed by +0.2% and
−0.3%. We retained outliers, including one 57.2 ms private-book run
paired with a 4.6 ms baseline run.

| Control, 240 pairs each | Median engine | Median whole road |
| --- | ---: | ---: |
| Changing market mix | −2.1% | +0.5% |
| Four books, mixed methods | +2.5% | +0.3% |
| Four books | +0.4% | −0.3% |
| Eight books | −7.0% | −2.3% |
| Private books | +0.8% | +1.9% |
| Disjoint ERC-20 | +4.5% | +1.0% |
| Shared ERC-20 | +1.5% | +0.7% |

Scanning all eligible keys adds work on disjoint calls. The disjoint
ERC-20 engine median fell 2.7% in the first 80 pairs and rose 4.5% in
the full sample. We cannot attribute the entire difference to grouping.

### Warm follower

Each pair starts fresh chains and overlaps execution with decoding and
sealing. The follower checks each batch against sequential execution.
Each short-queue or Zipf replay contains 20,000 orders and each holdout
replay contains 16,000. We kept both binary orders and all samples.

| Schedule | Pairs | Median elapsed | Summed old (s) | Summed new (s) | Faster |
| --- | ---: | ---: | ---: | ---: | ---: |
| Short queues | 12 | −18.2% | 6.140 | 4.654 | 12 |
| Zipf | 32 | −2.1% | 15.873 | 15.716 | 17 |
| Holdout | 12 | −13.9% | 5.768 | 5.058 | 8 |

In the first 12 Zipf pairs the median fell 3.0% but summed time rose
8.3%, so we ran another 20 pairs on that fixture. The table pools both
runs. The short-queue median fell in both launch orders. The holdout
changed by +0.2% in one and −25.9% in the other. These local estimates
depend on scheduling and machine load.

## Private books

The earlier schedule regressed on `clob`. All orders have identical
calldata but select a book by sender. With no common slot after two
calls, the executor threw away those calls and started STM from scratch.

Starting with `7f41556`, the revm path can keep both calls. It requires
one destination, identical full inputs, zero value and distinct senders.
The two opening calls must each change destination storage, with no slot
changed by both. That observation only selects a trial.

Each worker runs short queues against the **same post-prefix state**.
Calls in a queue see earlier writes in that queue. Record every accessed
destination slot, including read-only and reverted accesses. Sort the
unique keys from each queue together. If a key appears in more than one
queue, every occurrence must be read-only. Thus no omitted cross-queue
write can change a read, and each final written slot has one owner.

Suffix calls may read only their own sender and the destination, apart
from the fixed registry check. Only sender account changes, destination
storage writes and ordinary fee credits are allowed. Check remaining gas
in transaction order while keeping the original block gas limit visible
to the VM. A rejected call, a conflict or a failed eligibility check
sends the original road to STM. State read errors propagate. On success,
merge the final slots, accounts and fees into the prefix and return the
outcomes in order. No tentative result reaches the parent state.

On 26 signed schedules, 1,032 roads and 516,000 transactions matched
sequential execution and the previous build. There were no late
fallbacks. The 40 private roads retained 80 opening calls, verified
19,920 suffix calls and discarded none. Another 20 roads of `mix-clob`
used the same check. Arm 51 passed a separate 56,000-input comparison.

The following changes are medians of paired elapsed times on eight
workers. Each engine and whole-road comparison uses 160 pairs of 500
orders each. Each follower pair covers a fresh chain of 20,000 orders.
We pooled both launch orders, keeping all samples.

| Private books | Against `6fa3d86` | Against `407ab46` |
| --- | ---: | ---: |
| Engine | −15.7% (127/160 faster) | −7.8% (106/160 faster) |
| Whole road | −5.6% (105/160) | −3.2% (95/160) |
| Warm follower | −10.5% (33/48) | −9.7% (36/48) |
| Cold follower | −16.3% (7/8) | −0.3% (4/8) |

Total engine time fell on all four passes against each baseline. In a
separate 80-pair run against the sequential VM, the median speedups
were 3.68× in the engine and 1.74× over the whole road.

The warm result varied across runs. In the first 16 pairs against
`6fa3d86`, the median rose 5.0% and summed time fell 1.6%. Across
all 48, summed time fell from 18.520 to 16.802 seconds. Against
`407ab46`, it fell from 18.454 to 16.272 seconds. The cold sample
is small and showed little difference from the older build. These
local replays do not establish a network throughput gain.

Against `6fa3d86` we also ran 160 pairs per control, split equally
between the two fixture orders. No control saw validation aborts or late
fallbacks. Most shared schedules never take the private path. Small
changes with opposite signs for the median and total are inconclusive.

| Control | Median engine | Summed engine | Median whole road |
| --- | ---: | ---: | ---: |
| One shared book | +1.0% | −0.4% | +0.7% |
| Four books | −3.9% | +1.8% | −3.1% |
| Four books, mixed methods | −4.6% | +1.5% | −2.7% |
| Private and shared books by road | −8.6% | −8.2% | −2.6% |
| Shared ERC-20 | −2.7% | −13.9% | −1.7% |

## Checking the dispatch on `6fa3d86`

We compared `6fa3d86` with `407ab46` on 26 signed schedules. The
separate output check matched the sequential engine on 516,000 inputs.
All 1,032 paired roads agreed across builds on receipt counts, gas
and five hashes. The new build chose sequential execution directly
on 222 roads. It finished the other 810 through the parallel engine.
The old build fell back after speculation on 312 roads. The new one
had no late fallbacks in this check. These counts can vary when worker
timing changes. We also checked 56,000 inputs on the separate mode 51
research path.

The differential tests include a pair of groups that write disjoint
counters but each read both. Both groups initially qualify for queueing.
The later publication of a preceding transaction makes a sampled read
stale. The test checks the resulting recurrence against sequential
execution. A separate test with independent groups checks that the four
early jobs are among the 96 executions, with no repeats.

## Repeated-call timings

These runs exclude the extra sequential check. The table compares
`6fa3d86` with `407ab46` on eight workers, one pass in each fixture
order. Each row reports the median paired percentage change on roads
of 500 transactions. Negative changes mean less time. Whole-road time
includes decoding, planning, sealing and applying the block without
overlap between successive roads. We pooled the two within-road blend
schedules, each with five levels of sharing.

| Fixture | Pairs | Old fallbacks | New direct sequential | Old aborts | New aborts | Engine | Whole road |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Shared ERC-20 | 80 | 80 | 80 | 3,963 | 0 | −12.0% | −2.5% |
| One book | 80 | 80 | 80 | 3,548 | 0 | −5.3% | −3.4% |
| Two books | 80 | 80 | 0 | 3,784 | 0 | −24.4% | −14.4% |
| Four books | 80 | 80 | 0 | 7,082 | 0 | −52.6% | −36.2% |
| Eight books | 80 | 17 | 0 | 24,701 | 0 | −16.8% | −7.5% |
| Four books, mixed methods | 80 | 80 | 0 | 6,651 | 0 | −53.9% | −35.1% |
| Changing market mix | 80 | 34 | 32 | 12,995 | 0 | −10.7% | −3.9% |
| Mixed holdout | 64 | 32 | 12 | 9,478 | 1,245 | −11.7% | −9.2% |
| Zipf | 80 | 0 | 0 | 14,465 | 3,910 | −2.5% | +2.4% |
| Short queues | 80 | 0 | 0 | 12,580 | 12,435 | +3.4% | −0.9% |
| Private books | 80 | 0 | 0 | 0 | 0 | +9.4% | −2.2% |
| Disjoint ERC-20 | 80 | 0 | 0 | 0 | 0 | +4.3% | 0.0% |
| Zero-value ERC-20 | 80 | 0 | 0 | 0 | 0 | +0.4% | +2.2% |
| Blended books | 160 | 86 | 64 | 12,258 | 131 | −6.0% | −4.6% |
| Blended ERC-20 | 160 | 67 | 64 | 15,245 | 107 | −6.8% | −1.7% |

Across these 1,344 pairs, 332 roads ran directly in sequence. The
remaining 1,012 finished in parallel. There were no late fallbacks
in the new build. Validation aborts fell from 126,750 to 17,828.
The median paired changes were −9.6% in the engine and −5.5% over
the whole road. Summed times fell 23.0% and 11.4% respectively. These
figures depend on the fixture mix and cannot predict network throughput.

The shared book still has a serial dependency. Its gain comes from
avoiding the discarded STM attempt. The larger gain on four books
comes from executing four independent queues concurrently. In the
mixed-method case the new engine won 79 of 80 pairs.

The prefix check discarded 354 completed calls. Private books accounted
for 160, exactly two per road. The other 194 came from the blended
book schedules. Identical inputs are therefore a real cost on private
storage in that build even when validation never aborts. The Zipf case
also shows why fewer aborts alone do not establish a wall-time gain.

## Follower results with repeated calls

Each pair here covers a fresh chain and 20,000 signed transactions.
We reversed both launch and fixture order for the second run and kept
all samples. The follower overlaps decoding, execution, sealing and
application. Each batch has its tip, gas and computed hashes checked
against the serial reference.

| Workload | Sender cache | Total old (s) | Total new (s) | Median elapsed change | Faster |
| --- | --- | ---: | ---: | ---: | ---: |
| One book | Full | 11.704 | 10.846 | −6.3% | 9/12 |
| Four books | Full | 12.295 | 8.328 | −32.4% | 12/12 |
| Four books, mixed methods | Full | 12.231 | 6.855 | −45.4% | 12/12 |
| Private books | Full | 6.923 | 8.238 | +12.7% | 3/12 |
| One book | Cold | 10.123 | 8.334 | −12.3% | 6/8 |
| Four books | Cold | 9.729 | 5.893 | −38.4% | 8/8 |

Four books improved in both cache settings. The smaller single-book
effect varied with launch order. For example, the median cold saving
was 26.3% in one order and 9.2% in the other. Private books ran slower
in both orders with cached senders. Treat the exact percentages as
local replay estimates.

## Comparison with sequential execution

The comparison against the previous STM build includes the cost of
its frequent restarts. To isolate parallelism, we also interleaved the
new build with the sequential reference on the same inputs. The table
shows median reference time divided by new time across 80 pairs per
fixture. Values above one mean the new scheduler was faster.

| Fixture | Engine speedup | Whole-road speedup |
| --- | ---: | ---: |
| One book | 0.98× | 0.98× |
| Two books | 1.26× | 1.10× |
| Four books | 1.80× | 1.37× |
| Eight books | 2.41× | 1.57× |
| Four books, mixed methods | 2.02× | 1.47× |
| Private books | 2.98× | 1.66× |

On one shared book, `6fa3d86` stayed near sequential speed. On
private books, it regressed relative to `407ab46`. In a separate
four-pass comparison with the old build, the new one took 8.1% longer
in the engine on the median private road. Across those 160 pairs,
median whole-road time fell 1.1% while summed whole-road time rose
0.7%. Disjoint ERC-20 engine time fell 2.2% on the median road in
that repeat. The small effects on the disjoint control changed sign
across runs.

## Cost of successful calls

On `8caf4ff` we timed the ordinary Block-STM workers on five signed
workloads, with 40 roads of 500 calls per workload. The first four
columns of percentages divide accumulated elapsed time by the sum of
worker lifetimes. Handler time includes database reads. The last column
uses a different denominator. It is the median fraction of engine time
spent assembling the final state changes after the workers join.

| Fixture | VM handler | Parent slot reads | Publication | Validation | Final changes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 58.6% | 8.6% | 6.9% | 3.0% | 9.7% |
| `flow-tail` | 75.0% | 10.8% | 8.9% | 3.9% | 12.8% |
| `flow-cross` | 64.8% | 5.3% | 6.0% | 2.5% | 6.7% |
| `clob-8` | 69.4% | 5.5% | 7.6% | 2.7% | 10.1% |
| `erc20-disjoint` | 65.0% | 12.7% | 10.6% | 3.8% | 20.6% |

A parent slot read includes checking for local writers. Reads satisfied
by an earlier write accounted for at most 2.4% of worker time. The
instrumentation adds overhead. Worker intervals overlap and include
time off CPU. These percentages describe where elapsed time went.
They cannot be summed to predict a speedup.

### Version lookup and publication

If the last writer is earlier than the reader, every version is visible.
If it is the reader, exclude that final entry. A later writer still
requires a search. Estimates still block readers of that version.

On first publication, the reverse index records a vector of locations.
A write set is already unique by account, reset and storage key. Fee
credits stay separate. Replacing an incarnation withdraws every old
location missing from the new set and reports any newly written key
or fee. If either set has at most four keys, direct comparisons take
linear time in the larger set. For two larger sets the replacement
builds hash tables. The ordered publisher clears and rebuilds only the
affected range of the index before replacements.

Final assembly reserves space from the actual shard counts. It sorts
up to 8,192 slot changes on the calling thread and larger sets in
parallel. Validation, scheduling and the rules for resets and fees
are unchanged.

### Matched results on `420bb9a`

The reference is `dd5f0f6`. Both versions matched sequential execution
on the same 516,000 signed transactions across 1,032 roads and 26
schedules. They agreed on receipts, gas and all five hashes. Each
completed 255,000 ordinary STM runs, with zero validation aborts,
blocked attempts or restarts. Both discarded 97 calls on the two
blended book schedules. The separate mode 51 check matched sequential
execution on 56,000 inputs from the mixed fixtures.

The timing runs omit the extra outcome check. Each fixture contributes
160 paired roads. Negative numbers mean less time. The last column
combines both launch orders for each fixture, pass and road by taking
the geometric mean of the two new-to-old engine time ratios, then
reports the median across those matched groups.

| Fixture | Engine wins | Median engine | Median whole road | Engine with orders combined |
| --- | ---: | ---: | ---: | ---: |
| `flow-zipf` | 88 | −3.9% | −3.9% | −6.9% |
| `flow-tail` | 85 | −4.2% | 0.0% | −4.8% |
| `flow-cross` | 97 | −6.4% | −1.6% | −4.1% |
| `clob-8` | 97 | −6.5% | −4.2% | −10.3% |
| `erc20-disjoint` | 100 | −9.6% | −3.5% | −9.0% |
| All 800 pairs | 467 | −6.0% | −2.9% | −6.6% |

The build that ran first on each road had an advantage. The median
engine change was −11.7% when the candidate ran first and +1.9% when
it ran second. Combining both orders gave 236 engine wins out of
400 groups and a median whole-road change of −2.3%. Across all 800
pairs total engine time fell from 6.451 to 5.858 seconds. The
disjoint ERC-20 total rose 2.2% despite its lower median. We kept
all samples.

Across 464 further pairs covering private books, four books, the mixed
holdout, two native payment fixtures and shared ERC-20, median engine
time fell 2.2% and median whole-road time fell 2.7%. Some of these
controls bypass the changed STM path. Their movement gives an indication
of the noise in these timings.

### Warm follower with concurrent sealing

Each pair covers one fully cached replay of 20,000 calls over 40
consecutive roads. Both builds use mimalloc as in the Axion binary.
The first two time columns give median paired changes for the engine
inside the follower and the complete replay. Wins count faster replays.
The final three columns give median shares of candidate wall time
measured within each replay. Other planning is `plan - engine`.
The shares need not sum to 100%.

| Fixture | Pairs | Engine change | Wall change | Wins | Engine share | Other planning | Apply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 32 | −5.9% | +0.8% | 16 | 58.8% | 30.4% | 7.6% |
| `flow-tail` | 32 | −3.6% | −2.3% | 17 | 59.1% | 28.3% | 8.2% |
| `erc20-disjoint` | 32 | +7.6% | +5.8% | 14 | 41.2% | 41.6% | 11.1% |
| All | 96 | +0.6% | +1.1% | 47 | 55.3% | 31.5% | 8.7% |

This is an isolated engine improvement with no demonstrated follower
speedup. With mimalloc the first 60 replay pairs gave a 6.2% higher
median elapsed time. The repeat on 36 pairs gave a 1.9% lower median.
Over all 96 pairs elapsed time rose from 79.608 to 85.954 seconds
in total (+8.0%). The reference had four decode stalls and the
candidate had two. Recorded waits for sealing summed to 1.066 and
1.293 seconds respectively. The disjoint ERC-20 regression warrants
investigation before adopting this change outside the research branch.

The default pipeline test uses the system allocator. Its first 36
pairs gave a 16.8% higher median elapsed time and the next 60 gave
a 2.8% lower median. Pooling all 96 gave a 1.4% higher median,
46 wins and 2.3% lower summed time. These runs give no consistent
evidence of an end-to-end gain with that allocator.

In the separate stage harness, the median time after the engine
returned and before planning finished was 1.56 ms on `flow-zipf`,
1.73 ms on `flow-tail` and 0.77 ms on `erc20-disjoint`. Per road,
divide `post_engine_ns` by `plan_ns - engine`. The median result
was 64.4%, 66.9% and 53.9% respectively. That interval includes
processing outcomes and staging state. The timer does not separate
those costs.

The stage harness alternates builds after each road, giving background
cleanup time between roads. The follower runs 40 consecutive roads
against pending state while decoding and sealing overlap. Host load,
allocator behaviour and scheduling can affect these two measurements
differently. Neither measurement includes live consensus or network
delay.

The [next comparison](../axion-executor/README.md) measures receipt
construction and state staging after the engine returns.

## ERC-20 transfers with distinct recipients

We repeated the two nonzero ERC-20 workloads from the broader
comparison against the branch point `3d9070a`. Before the changes
below, `e7d5bb6` won 28 of 32 follower pairs and processed 29.6%
more transfers per second in aggregate. The earlier pooled slowdown
did not repeat. Inside the engine, however, disjoint transfers still
took 9.6% longer in total. That comparison used inherited Rayon
priority. The new comparison below sets it explicitly, so the two
ratios should be kept separate.

The original private-book schedule required identical calldata. Token
transfers to different recipients missed that path, even if each sender
and recipient appeared only once. The executor now also considers a
road with a common target, zero native value, a common selector and
input length, and distinct first ABI words. These conditions select a
trial. They give no guarantee about the slots accessed by the contract.

The first two calls execute in order. When both access destination
storage and their changed slots are disjoint, the existing
[private storage check](#private-books) can keep their output and run
the suffix in parallel. This includes zero-token transfers that leave
both balances unchanged. The suffix sees the opening reads and writes
through the overlay. A subsequent write takes precedence over a cached
read. If the opening calls share a write, the existing four-call probe
can continue sequentially. Cross-queue aliases, repeated senders or
insufficient remaining gas still require ordinary execution from the
original state.

Receipt hashing also reuses an encoding buffer, hashes event data
directly from the log and skips the intermediate tree vector for a
single event. A separate reference test compares the encoded roots
below, at and above the threshold for parallel hashing.

### Measurements against `e7d5bb6`

Each row covers 160 paired roads of 500 signed calls. Times are median
paired changes in elapsed time. The engine includes certification.
Whole-road time includes decoding, planning, sealing and apply.

| Token transfers | Engine | Engine wins | Whole road | Whole-road wins |
|---|---:|---:|---:|---:|
| Distinct recipients, empty the sender | −13.2% | 109 | −1.7% | 87 |
| Distinct recipients, leave one unit | −13.5% | 107 | −1.4% | 87 |
| Distinct recipients, zero amount | −13.9% | 99 | −5.7% | 99 |
| One shared recipient | +1.5% | 76 | −4.1% | 91 |
| Mixed recipients within a road | −4.5% | 89 | −4.7% | 94 |

Across the three distinct-recipient rows the executor retained 960
opening calls and certified 239,040 suffix calls without discarding any.
Across all five rows median road time fell 3.2% and total time fell
3.2%. The shared and mixed rows bypassed the new private trial.
For mixed recipients, total road time rose 5.0% despite the lower
median. These local runs were sensitive to host load.

On a separate correctness pass, VM outcomes matched sequential execution
on 596,000 signed inputs across 30 schedules using default Block-STM and
56,000 more on mode 51. The two builds agreed on gas, receipt counts and
all five hashes on 1,304 roads. The only discarded opening calls were
the 97 on the two mixed book fixtures. Neither build needed a late
fallback.

### Concurrent ERC-20 follower

We ran eight passes in each sender-cache condition on a nine-CPU
host. Each pair covered 20,000 transfers through the follower. Both
builds used mimalloc, eight workers per pool and the follower's bulk
priority for execution, recovery and sealing. The test processes
alternated after whole replays. We reversed the fixtures and binaries
after four passes. Each row pools cold and fully cached runs.

| Transfers | Median engine | Median wall | Total wall | Wall wins |
|---|---:|---:|---:|---:|
| Distinct recipients, empty the sender | −20.2% | −13.3% | −33.0% | 13/16 |
| Distinct recipients, leave one unit | −21.6% | −5.3% | −17.0% | 11/16 |
| Distinct recipients, zero amount | −24.4% | −9.7% | −2.6% | 11/16 |
| One shared recipient | −1.3% | +3.3% | +26.6% | 7/16 |

Across all 64 pairs the median wall time fell 8.3% and summed time
fell 2.0%. Summed cold time rose 1.4% and summed cached time fell 7.9%.
The shared-recipient workload was particularly noisy. One cold pair
took 0.714 and 3.185 seconds. Its engine took 0.150 and 0.172 seconds,
while the wait for sealing increased by 0.973 seconds. All samples
are included.

A separate repeat focused on the same shared recipient. The original
one-unit balance fixture took 1.1% longer at the median and 2.3% less
time in total (7/16 wins). Starting with two units per sender, median
time rose 6.7% and total time rose 27.4% (5/16 wins). No shared-recipient
gain was established for that change.

### One shared ERC-20 balance

The next comparison isolates the shared balance change in `870b45f`
against `85507c6`. Default Block-STM keeps the first four VM executions
of a batch with one target, method and recipient. If all four debit
one slot and credit the same other slot by the second argument, it
tries consecutive queues. Starting from the fourth call's actual
balance, a checked prefix sum of the amounts predicts each queue's
opening and closing balance. Only the opening value is seeded. The
VM executes every call, including intermediate reads, refunds and logs.

The first queue starts from the actual prefix. Each queue must write
the shared slot and end at the next queue's predicted opening. The last
queue must also reach its predicted close. This proves the openings in
order, provided the other reads and writes pass the usual checks.
Senders must be distinct. No other slot written by one queue may be
accessed by another. Account, fee and remaining gas checks still apply.
Two incorrect boundaries could cancel in the final sum and still give
wrong logs, so checking the last balance alone would be insufficient.
Overflow, failed validation or a speculative execution error causes a
sequential restart before publication.

Each row below covers 240 paired roads of 500 signed calls. Times are
median paired changes, including decode, planning, sealing and apply in
the whole-road column. The last two fixtures change recipient patterns
between roads.

| Transfers | Engine | Engine wins | Whole road | Whole-road wins |
|---|---:|---:|---:|---:|
| Shared recipient, empty the sender | −63.9% | 236 | −20.8% | 216 |
| Shared recipient, leave one unit | −65.7% | 238 | −24.1% | 225 |
| `mix-erc20` | −47.5% | 178 | −12.6% | 172 |
| `erc20-switch` | −17.9% | 171 | −10.0% | 166 |

Across the first two rows, 1,920 opening calls and 238,080 suffix
calls ran without a discard or retry. Median engine time fell 64.87%
and median whole-road time fell 22.95%. The within-road mixture
(`blend-erc20`) bypassed the prediction. Across 80 control pairs its
median road time fell 0.7% and total time rose 1.4%.

The concurrent follower replayed 20,000 transfers per pair on a
nine-CPU host. Each cache condition pools both shared fixtures, 12
pairs each. Throughput divides total calls by summed wall time.

| Sender cache | Old seconds | New seconds | Throughput change | Wins |
|---|---:|---:|---:|---:|
| Empty | 9.898 | 7.147 | +38.5% | 22/24 |
| Full | 6.132 | 3.553 | +72.6% | 23/24 |
| Pooled | 16.029 | 10.700 | +49.8% | 45/48 |

These are local follower replays with classical signatures and
overlapping stages. The pooled figure weights the two cache conditions
equally by call count. It excludes network and consensus.

Separate sequential checks covered 596,000 default inputs, 56,000
on mode 51 and eight 500-call token edge cases. VM outputs matched
and both builds agreed on gas, receipt counts and all five hashes.
The two overflow cases restarted sequentially and reproduced one
and 247 reverted receipts respectively.

### Mixed ERC-20 recipients in one road

The comparison from `ba9e675` to `3e0ffd5` keeps the single-recipient
optimisation on both sides. The change concerns calls with a mixture
of first arguments to the same two-word method. At least one argument
must occur four times. The trial tracks up to 16 repeated arguments
and allows any number of singletons. As before, only actual VM writes
can identify a candidate balance.

* **Short groups.** When every group fits one worker's share, retain
  the first two executions and put each repeated argument's remaining
  calls in one queue. Pack singleton calls separately. Within each
  queue execution follows block order. The usual exclusivity check
  covers every written slot, including reads by other queues.
* **Long groups.** Otherwise keep a sequential prefix through the first
  occurrence of each repeated argument, with a minimum of two calls.
  Decline if this would exceed 128 calls or a quarter of the road.
  Assign consecutive ranges to workers. Each range starts with a
  predicted balance for every tracked slot and must finish at the
  corresponding checked prefix sum for every slot.

The second check also covers a range with no expected deposits to a
given balance. A different call might read or write it. Passing the
balance through unchanged is valid, and a wrong boundary invalidates
the entire trial. A failed trial restarts sequentially. In particular
two recipients may alias one slot and cause a speculative read that
serial execution never makes. Replay determines whether the error is
real. Prefix discovery misses leave the prior schedules available.

On the ten mixed workloads the executor retained 3,000 opening
calls and verified 197,000 suffix calls. All 400 roads completed
without discards, re-execution or fallback. In the broader check,
756,000 default inputs, 56,000 mode 51 inputs and 4,000 edge-case
inputs matched sequential VM outcomes. Both builds agreed on gas,
receipt counts and five hashes for all 1,632 roads. The only two
sequential restarts were the intentional overflow cases.

Each timing row covers 80 pairs of 500 signed calls across both build
orders. The time columns give median paired changes. The last column
compares summed wall times, including outliers.

| Input | Engine | Engine wins | Whole road | Road wins | Total wall |
|---|---:|---:|---:|---:|---:|
| Main blend | −54.6% | 67 | −17.2% | 57 | −17.2% |
| Held-out blend | −47.2% | 68 | −12.8% | 55 | −13.9% |
| One recipient gets 25% | −37.6% | 68 | −11.5% | 60 | −19.9% |
| One recipient gets 85% | −62.9% | 72 | −20.7% | 65 | −13.9% |
| One recipient gets 80% | −63.7% | 73 | −15.1% | 51 | +4.0% |
| Two balanced | −57.9% | 76 | −17.6% | 70 | −16.5% |
| Eight balanced | −23.9% | 70 | −1.8% | 45 | −5.2% |
| Sixteen balanced | −7.8% | 54 | −2.0% | 43 | −2.6% |
| Two skewed | −61.1% | 78 | −21.3% | 73 | −25.2% |
| Eight skewed | −53.5% | 74 | −18.8% | 63 | −13.5% |

Across 800 pairs, median engine time fell 50.7% (700 wins), median
whole-road time fell 14.5% (582 wins) and summed wall time fell 13.7%.
The eight schedules using predictions saved 17.3% at the whole-road
median. For eight and sixteen balanced recipients the median saving
was just 1.8% across 160 pairs. The original scheduler already ran
those independent chains in parallel.

On 400 control pairs with one recipient or all distinct recipients,
median engine time rose 2.3%, median whole-road time rose 0.9% and
summed wall time rose 0.5%. The largest median whole-road increase
was 2.3% on zero-amount transfers. These small regressions merit a
repeat under a fixed CPU allocation.

The [paired follower timings](../axion-pipeline/bench/erc20-mixed-wall.csv)
cover six schedules with 20,000 calls per replay. Each build processed
1.92 million signed calls. The baseline is `ba9e675` and the latest
column measures `3e0ffd5`.
The median takes the throughput ratio within each pair. The pooled
ratio divides the old summed wall time by the new summed wall time.

| Sender cache | Old seconds | New seconds | Median throughput | Pooled throughput | Wins |
|---|---:|---:|---:|---:|---:|
| Empty | 23.616 | 18.046 | +16.2% | +30.9% | 37/48 |
| Full | 10.617 | 8.319 | +38.4% | +27.6% | 41/48 |
| Both | 34.233 | 26.365 | +25.1% | +29.8% | 78/96 |

The first set of 48 pairs gained 29.1% at the median and the repeat
gained 19.8%. Host stalls affected the totals. One cold two-recipient
pair took 4.160 seconds on the old build and 0.310 on the new one.
Leaving out that pair reduces the pooled gain to 15.4%. All pairs
are included above. On the sixteen-recipient fixture the median gain
was 8.1% but pooled throughput fell 2.5%. These are local follower
replays with the same nine-CPU setup as the single-balance comparison.

## Shorter openings on mixed ERC-20 calls

The comparison from `7fb6124` to `7dcbe74` keeps nine execution
workers on both sides. The earlier executor could run dozens of
calls in sequence to discover balances before starting parallel work. On one
500-call road with eight skewed recipients, the last recipient
appeared at call 90. One long queue accounted for most transfers.

### Choosing how much to execute in order

Count repeated first arguments after canonical ordering. A short
group fits within one worker's share of the road, rounded up. The
existing admission checks still apply, including the 16-group limit.

* When a short group would extend discovery by at least 12 calls
  after the last long group first appears, the executor discovers
  only the long groups. It keeps at least two opening calls. Each
  short group gets an independent queue for its remaining calls.
  Other calls stay in their original ranges. The 12-call threshold
  is a scheduling choice.
* When all repeated groups are long, cover every call and fit one
  per worker, the executor estimates whether discovery pays. Let
  `p` be the opening length needed for prediction, `n` the call
  count, `w` the worker count and `m` the largest group size. The
  executor keeps the queues intact if `2 + m <= p + ceil((n - p) / w)`.
  The left side bounds the longest queue plus two initial calls.
  The right side assumes perfect load balancing after discovery.
  The estimate assumes equal call cost. It can choose poorly.

### Why independent queues cannot observe a stale balance

Each ordered range starts with predicted balances and must finish at
the checked closing values. Keeping positions fixed preserves the
order of accesses between ranges. An empty range must leave every
balance unchanged. For the cross-queue check, the executor represents
the entire sequence of verified ranges by one write per predicted
balance, using its final closing value. Any independent queue touching
that slot therefore invalidates the trial, even if it only reads the
balance to produce a log. The ordinary ownership check covers every
other slot. A failed mixed trial restarts in order.

The VM also shares immutable calldata with the decoded transaction.
On the default private path, workers place each outcome in its final
position in the opening's preallocated buffer. The gas check requires
an executed outcome in every position and a failed trial drops the
entire buffer. The research publisher still keeps its suffix separate
because it can retry from the same opening.

### Measured work and execution time

The [paired road data](../axion-pipeline/bench/erc20-queue-opening.csv)
cover 240 distinct roads of 500 signed calls each. We alternated
binaries after each road, ran three passes, then reversed both fixture
and binary order for another three passes. Both builds used mimalloc
and default Block-STM on a shared nine-CPU Linux host.

Opening counts are totals for a single pass. All 120,000 calls ran
in the VM. Of those, 119,377 ran in certified queues, up from 116,943.
Neither build retried a call, discarded an opening or fell back on
these roads.

The road table uses throughput ratios, computed as earlier elapsed
time divided by new elapsed time, minus one. The paired median uses
all 1,440 comparisons. Pooled throughput uses the ratio of summed times.
To balance launch order for each road, take the median ratio when each
build runs first, then the geometric mean of those two medians. The
balanced columns give the median of those ratios across distinct
roads and count wins at that level. Road time includes decoding,
planning, sealing and applying state in sequence.

| Workload | Old serial calls | New serial calls | Engine median | Engine pooled | Engine balanced | Wins | Road median | Road pooled | Road balanced | Wins |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All | 3057 | 623 | +3.44% | +0.82% | +1.98% | 129/240 | +0.94% | −2.58% | +0.40% | 126/240 |
| blend-erc20 | 107 | 107 | −1.32% | −28.07% | −3.37% | 13/40 | +0.41% | −8.26% | −1.99% | 17/40 |
| multi-held | 135 | 135 | −1.01% | −11.01% | −0.35% | 20/40 | −0.06% | −0.82% | +0.65% | 21/40 |
| multi-2 | 105 | 105 | +1.05% | +24.75% | +1.16% | 21/40 | +0.18% | +6.98% | +0.48% | 23/40 |
| multi-8 | 925 | 100 | +9.74% | +8.30% | +15.29% | 29/40 | −0.15% | −5.28% | −0.28% | 19/40 |
| multi-16 | 80 | 80 | +1.33% | +6.58% | +1.93% | 21/40 | +2.77% | −0.89% | +1.55% | 24/40 |
| skew-8 | 1705 | 96 | +11.99% | +13.81% | +7.06% | 25/40 | +2.65% | −3.44% | +2.69% | 22/40 |
| Eight recipients | 2630 | 196 | +11.06% | +11.37% | +10.89% | 54/80 | +1.21% | −4.36% | +0.24% | 41/80 |
| Other four | 427 | 427 | −0.18% | −5.39% | −0.87% | 75/160 | +0.51% | −1.53% | +0.40% | 85/160 |

The schedule shortened the opening on 37 of 40 balanced eight-recipient
roads and 39 of 40 skewed ones. For those two fixtures together, the
paired median engine gain was 9.65% forward and 13.70% in reverse.
The median saving per 500 calls was about 212 microseconds on each
fixture. One pass over all six fixtures moved 2,434 of 3,057
opening calls into certified parallel queues, a 79.62% reduction in
serial work by count.

The other four workloads kept their opening lengths. Their engine
throughput fell 0.87% after balancing run order. This comparison measures all changes
together and provides little evidence of a general VM speedup from
sharing buffers alone. Across all six workloads, the paired median
engine result was −6.81% with the old binary first and +13.39% with
the new one first. Whole-road pooled throughput declined 2.58%.

### Full-cache follower replay

The [follower repeat](../axion-pipeline/bench/erc20-queue-opening-follower.csv)
uses two copies of each build. Each process takes each position once
over four passes, then the fixture and process order reverse. A
comparison covers a fresh 20,000-transaction replay per copy, with
nine execution, eight recovery and eight sealing workers. For each
build, sum the times of both copies before taking ratios. All
observations are included. The table gives paired medians except for
pooled throughput and wins. CPU saved is one minus candidate CPU time
divided by baseline CPU time. Execution workers also run planning tasks.
Timings exclude forwarding, networking, consensus and durable storage.

| Workload | Engine throughput | Execution CPU saved | Process CPU saved | Follower throughput | Follower pooled | Follower wins |
|---|---:|---:|---:|---:|---:|---:|
| All ERC-20 | +2.68% | +0.16% | −0.54% | +1.28% | +6.23% | 25/48 |
| blend-erc20 | +2.27% | +0.07% | −0.30% | −1.41% | −2.11% | 4/8 |
| multi-held | −15.67% | −0.47% | −2.65% | −9.57% | −16.63% | 2/8 |
| multi-2 | +1.55% | +4.68% | +3.68% | +7.36% | +10.68% | 5/8 |
| multi-8 | +22.90% | +5.31% | +5.68% | +13.17% | +30.05% | 5/8 |
| multi-16 | +14.04% | +2.81% | +0.32% | +12.15% | +26.53% | 5/8 |
| skew-8 | +3.01% | −11.06% | −6.73% | −1.58% | −2.80% | 4/8 |
| Eight recipients | +6.89% | −3.32% | −0.58% | +1.99% | +14.36% | 9/16 |
| Other four | −0.36% | +1.25% | −0.54% | +1.06% | +2.47% | 16/32 |

Across the six fixtures the new follower won 25 of 48 comparisons.
Its median throughput change was −0.98% forward and +5.83% in reverse.
The median absolute wall-time difference between two copies of the
same binary, divided by their mean, was 13.48% for the baseline and
23.49% for the candidate. The +1.28% overall median lies well within
this variation.

On `multi-8` the shorter opening helped in both the isolated engine
and the concurrent follower comparison. On `skew-8` the engine's
isolated gain came with 11.06% more execution-worker CPU time in the
follower and a median throughput loss of 1.58%. The held-out blend
also lost 9.57% with unchanged opening lengths. These results support
a reduction in serial work and faster isolated execution on the two
eight-recipient schedules. They leave the overall follower throughput
effect unresolved. All 192 follower replays matched the sequential
reference for every road, including the same gas and five hashes
across the eight processes.

### Reproducing the shorter openings comparison

Build the two commits with Rust 1.101.0 on Linux. Keep a copy of
the frontier executable and pipeline test binary for each build.
Use `OLD` and `NEW` for frontier and `BASE` and `TEST` for the
corresponding pipeline binaries. Use the same signed fixtures as in
[replaying mixed recipients](#replaying-mixed-recipients).

```sh
cargo build --release --locked -p axion-giga --features pq,exact-repair --example frontier
cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run

lab=crates/axion-giga/examples/frontier
bench=crates/axion-pipeline/bench
out=$(mktemp -d)
export RAYON_NUM_THREADS=9 FOLLOW_PLAN=1
unset RECOVERY_ONLY CHECK_OUTPUT
cases="blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8"
forward=
reverse=
for name in $cases; do
    forward="${forward:+$forward,}$LOADS/$name"
    reverse="$LOADS/$name${reverse:+,$reverse}"
done
python3 -B "$lab/stages.py" "$OLD" "$NEW" "$forward" 20000 500 9 3 1 > "$out/fwd.csv"
python3 -B "$lab/stages.py" "$NEW" "$OLD" "$reverse" 20000 500 9 3 1 > "$out/rev.csv"

unset FOLLOW_PLAN
export AXION_FOLLOW_OVERLAP_TIME=1 AXION_FOLLOW_POOL_TIME=1
AXION_FOLLOW_BENCH="$forward" python3 -B "$bench/pool_controls.py" "$BASE" "$out/copies" --candidate-binary "$TEST" --cache-pct 100
```

The road CSV restores the original build labels for the reverse run.
`first` denotes which binary ran first. For these six fixtures both
builds finished every private trial. Subtract the `verified` counter from
500 to recover the number of opening calls. The follower CSV is the
driver's `copies/samples.csv` unchanged.

### Differential checks

With `CHECK_OUTPUT=1`, one pass per fixture and nine workers, each
build matched the sequential outcomes for 556,000 signed inputs on
default Block-STM and 56,000 on research mode 51. The two builds
also agreed on gas, receipt counts and five hashes on all 1,224
paired roads. No trial discarded calls on these fixtures. Separate
unit tests require rejection of aliases and cross-queue reads and
check the result against sequential execution after fallback.

```sh
export CHECK_OUTPUT=1 FOLLOW_PLAN=1
check_roads() {
    arm=$1
    shift
    inputs=$(printf "$LOADS/%s," "$@")
    python3 -B "$lab/stages.py" "$OLD" "$NEW" "${inputs%,}" 20000 500 9 1 "$arm"
}
check_roads 1 blend-erc20 multi-held multi-quarter multi-burst multi-late multi-2 multi-8 multi-16 skew-2 skew-8 erc20-shared partial-shared erc20-disjoint partial-disjoint erc20-transfer erc20-switch mix-erc20 > "$out/tokens.csv"
check_roads 1 transfer transfer-tight transfer-one transfer-fan transfer-hub transfer-hub-wide clob clob-shared flow-zipf flow-holdout flow-tail > "$out/controls.csv"
check_roads 51 flow-holdout flow-zipf flow-tail > "$out/research.csv"
```

## VM setup for repeated calls

The comparison from `94e3270` to `33d1699` keeps the transaction
order, serial opening and lane assignment unchanged. Three changes
reduce work inside the engine.

* Each VM reserves space for eight frame records. It initialises an
  interpreter when execution first reaches that depth and reuses it
  on subsequent calls. A single-frame call avoids seven unused
  32 KiB stacks and eight temporary 4 KiB memory buffers. That saves
  256 KiB of allocation requests per VM. Resident memory depends on
  the allocator and the pages the VM touches.
* Each thread can retain one private legacy program across lanes.
  A new lane still loads the program from its current state. After
  the usual copy budget check, it can reuse the previous analysis
  only for identical original bytes. The bytecode and jump table
  must fit in 32 KiB. Delegations take a separate path. The retained
  program carries no account or storage state, gas or transaction
  results.
* The Ethereum precompile provider returns the result or reports a
  miss in one lookup. A miss leads to the native address check.
  Ethereum keeps priority when the two providers share an address.

### Work removed

A separate [counter run](../axion-pipeline/bench/erc20-vm-counts.csv)
covered the same six fixtures in one process. Their signed inputs
all call the same 2,012-byte token program. Across 240 roads the
engine built 6,604 VMs. Of 6,364 requests for lane-local legacy
copies that would each have required a scan, nine ran the analyser,
one per worker. The other 6,355 reused a matching program. This
99.86% reduction applies to the worker copies alone. A workload
that rotates through different programs can miss on every request.

The `skew-8` fixture built 1,584 VMs across 40 roads. The frame
change alone avoids about 9.9 MiB of allocation requests per road
at depth one. On `multi-8` the same estimate is 2.68 MiB, because
the scheduler needed only 429 VMs for those 40 roads.

### Single execution on signed roads

The [2,880 paired observations](../axion-pipeline/bench/erc20-vm-setup.csv)
come from two separate launches of the six-fixture comparison.
Each launch replays the same 240 roads three times per direction.
A road contains 500 calls. Both versions ran 623 opening calls and
119,377 private calls per pass, with no discards, retries or fallbacks.

Each throughput change uses baseline time divided by candidate time,
minus one. To balance run order on each road, take the geometric mean
of the median ratios with each build first. Report the median across
roads. Each combined column recomputes this statistic using all twelve
observations per road. Wins count roads with a combined engine ratio
above one. Pooled throughput uses the ratio of summed times. Road time
also includes decoding, planning, sealing and applying the result.

| Workload | Engine run 1 | Engine run 2 | Engine combined | Engine pooled | Wins | Road combined | Road pooled |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All | +1.51% | +2.29% | +2.37% | −2.83% | 138/240 | +1.30% | −0.77% |
| blend-erc20 | +7.28% | −3.89% | +1.32% | +6.50% | 22/40 | +2.05% | +7.34% |
| multi-held | −3.25% | +3.10% | +1.17% | −2.26% | 22/40 | +1.30% | +0.67% |
| multi-2 | +2.93% | +5.37% | +2.71% | −17.38% | 24/40 | +0.91% | −8.56% |
| multi-8 | −7.55% | +4.71% | −1.95% | −10.13% | 18/40 | +2.00% | −3.28% |
| multi-16 | +1.61% | −0.03% | +4.01% | +0.07% | 24/40 | +1.53% | −0.16% |
| skew-8 | +6.16% | +4.11% | +4.04% | +9.55% | 28/40 | +0.25% | +1.31% |

Only `skew-8` gained in both engine runs and on pooled engine
throughput. Across all six schedules total engine time grew from
7.103 to 7.310 seconds. One observation of `multi-2` road 2 accounted
for 161.37 ms of the 206.86 ms difference. It took 163.67 ms against
2.31 ms. The candidate's other eleven measurements on that road took
1.14 to 3.60 ms. The cause is unresolved. All samples remain in the
table. Both launches had lower pooled engine throughput, down 3.45%
and 2.19% respectively.

### Other workloads

The [control run](../axion-pipeline/bench/vm-setup-controls.csv)
used two passes in each direction and 40 roads per fixture. Engine
throughput rose on 83 of 160 roads after balancing launch order.
The pooled figures show a loss across these controls. The data give
little evidence of a general speedup.

| Control | Engine balanced | Engine pooled | Wins | Road balanced | Road pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| All | +1.68% | −7.49% | 83/160 | +0.13% | −3.97% |
| transfer | +3.65% | −12.74% | 22/40 | −0.76% | −3.01% |
| transfer-hub | −0.33% | +6.27% | 18/40 | −3.26% | −4.05% |
| clob | +4.46% | −4.45% | 22/40 | +2.69% | −4.94% |
| flow-zipf | +1.19% | −10.20% | 21/40 | +2.69% | −3.55% |

### Concurrent follower with cached senders

The [follower samples](../axion-pipeline/bench/erc20-vm-follower.csv)
cover two launches of the same four-process comparison, for a total
of 384 signed replays. Each comparison sums two copies of each build
over 20,000 calls per copy. The pools use nine execution workers,
eight recovery workers and eight sealing workers. The table shows
medians over matched comparisons, except for pooled throughput and
the number of follower wins. CPU saved is one minus the ratio of
candidate to reference CPU time. The execution pool also handles
planning. The replay excludes live networking, consensus and durable
writes.

| Workload | Engine throughput | Execution CPU saved | Process CPU saved | Follower throughput | Follower pooled | Wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| All ERC-20 | −1.18% | +1.02% | +0.60% | −5.10% | −1.15% | 41/96 |
| blend-erc20 | −7.48% | −0.62% | −0.19% | −7.91% | −15.86% | 5/16 |
| multi-held | +8.77% | +2.25% | +4.41% | +7.21% | +18.46% | 9/16 |
| multi-2 | −2.79% | +1.55% | +0.18% | −7.91% | −10.44% | 7/16 |
| multi-8 | +6.73% | +1.70% | +2.20% | −3.98% | +3.94% | 7/16 |
| multi-16 | −14.46% | +0.43% | +1.05% | −13.11% | −4.27% | 4/16 |
| skew-8 | +5.99% | +5.65% | +3.44% | +8.08% | +5.35% | 9/16 |

The median follower change was negative in both launches, down
4.15% and 6.28%. Across both launches pooled throughput fell
from 63,532 to 62,801 transactions per second. The execution pool used 1.02% less
CPU time at the paired median but 2.31% more in total.

On `skew-8`, median throughput rose 2.68% in the first launch and
21.88% in the second. Execution CPU savings were 0.02% and 9.00%
respectively. The combined result favours this workload. It does
not establish that the earlier CPU regression has been recovered.

There is considerable timing noise. For each comparison, divide the
absolute difference in elapsed time between copies of the same build
by their mean. The median difference was 25.47% for the old build and
29.56% for the new build. The change across all six schedules was
−6.39% in forward order and +3.02% in reverse order. All 384 replays
matched the sequential reference. Keep this as a research result.
The reduction in repeated work has not demonstrated a general
follower throughput gain.

### Reproducing the VM comparison

Repeat the [paired road and follower commands](#reproducing-the-shorter-openings-comparison)
using the revisions above. Run the six-fixture commands twice with
fresh processes and output directories. For the controls, use
`cases="transfer transfer-hub clob flow-zipf"`, rebuild both fixture
lists, then run only the two stage commands with two passes instead
of three. Use the unmodified binaries for timings.

The separate [differential checks](#differential-checks)
cover 556,000 signed inputs in default mode and 56,000 in mode 51.
Both builds matched their sequential outcomes and agreed on receipt
counts, gas and five hashes on all 1,224 paired roads.

For the counter run only, increment relaxed atomic counters on entry
to `axion_engine::evm`, on a legacy program after the copy budget
check in `Codes::get` and on entry to `legacy_copy`. In frontier arm 1,
record their changes across `self.stm.execute`. Use a single forward
pass with the same nine workers, keeping the process alive between
fixtures. Worker assignment can change the number of initial scans.

## Sender rows and private call logs

The comparison from `6738394` to `2727011` changes the cost of a
successful call and the work around it. The scheduler, VM instructions,
gas accounting and certification rules stay the same.

### Sharing physical reads within a cut

Ordering reads a sender's nonce. The VM loads its account and may
check for code. Staging needs the old physical rows again to compute
the state change. On an ordinary funded sender this can mean three
lookups of one account and two of its code row.

One table lives for the duration of planning on a specific parent
view. Each lookup checks at most two slots. A hit requires equality
of the full 25-byte physical key. Two occupied slots with other
keys cause an ordinary read. The table starts empty, so registering
a cut does not force any account or code reads. It has four slots per
input rounded up to a power of two, with a ceiling of 16,384 slots.

A miss still checks pending changes, resident rows and the backing
store in order. A successful read can retain absence, a deletion
with its original key, or the prior row. Errors propagate and never
initialise a slot. Two readers can race to fill the same slot. Each
returns the value it actually read, even when the other key wins.
Only account and code accesses take this path. Synthetic balances,
block hooks and speculative versions still apply over these rows.

### Sizing the VM log buffer

revm already reuses its undo journal. It moves the log vector into
each execution result. On these transfers the first log normally
grows the vector to four entries. After a private call emits exactly
one log, the same lane reserves space for one on its next call.
Additional logs can grow the vector normally. The hint changes
capacity only. A test exercises zero, one and two logs, then a
revert after two emissions, within the same private trial.

### Measured work

The [counter pass](../axion-pipeline/bench/erc20-row-log-counts.csv)
covered 240 roads of 500 signed ERC-20 calls each. Counters were
absent from the timing builds. The uncached column counts requests
reaching the ordinary prior lookup, including in-memory hits.
The counters do not measure disk traffic.

| Work in one pass | Uncached | With both changes | Reduction |
| --- | ---: | ---: | ---: |
| Account row lookups | 361,428 | 126,961 | 64.87% |
| Code row lookups | 241,188 | 138,903 | 42.41% |
| Total lookups | 602,616 | 265,864 | 55.88% |
| Log entries reserved in private results | 477,508 | 138,469 | 71.00% |

Both builds retained 119,377 actual logs in private results. With
80 bytes per log descriptor, their combined vector capacity fell
from 38,200,640 to 11,077,520 bytes. The mean reduction was 110.36 KiB
per road. The table itself took 112 KiB per road on this build,
with 2,048 slots of 56 bytes each. The new table takes one allocation
and the buffers are spread across hundreds of outcomes with different
lifetimes. These figures do not establish lower peak memory use.

### Where the time moved

The [exploratory comparisons](../axion-pipeline/bench/erc20-row-log-trials.csv)
used two passes in each direction per variant. Each cell below gives
the median throughput change over 960 matched observations. The first
trial built an address map for all candidates before ordering. Its cost
was visible before the engine ran. The second filled a bounded table
lazily on 25-byte prior lookups. The third changed only log capacity.

| Trial | Before VM | Engine | After VM | Planning | Whole road |
| --- | ---: | ---: | ---: | ---: | ---: |
| `s1` address map | −15.71% | −0.15% | +4.49% | −2.98% | −0.60% |
| `s2` bounded table | −3.24% | +4.79% | +5.21% | +3.41% | +1.71% |
| `l1` log reservation | +3.67% | +1.75% | +0.23% | +0.45% | +1.67% |

The [combined build](../axion-pipeline/bench/erc20-row-log.csv)
restricts the table to typed account and code accesses and includes
log reservation. It ran three passes in each direction, giving 1,440
comparisons. With 120,000 inputs per pass both builds ran 623 opening
calls and 119,377 private calls. Every trial completed without discarded
calls or retries. The exploratory and final timings come from separate
processes. Their gains cannot be added.

Each change is the reference time divided by the new time, minus one.
For each of 240 roads we take the median ratio in each launch order
and combine the two by geometric mean. The first five columns report
the median across roads. The pooled columns use summed times. Planning
is the sum of the three intervals before, inside and after the engine.
The last of those includes receipt construction and state staging.
Whole-road time adds decoding, sealing and applying the result.

| Workload | Before VM | Engine | After VM | Planning | Whole road | Engine pooled | Road pooled |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All | −4.69% | +2.08% | +4.81% | +0.91% | +0.08% | +6.26% | −0.10% |
| blend-erc20 | −1.64% | +6.98% | −0.26% | +1.92% | +3.17% | −2.81% | +0.76% |
| multi-held | +0.58% | −1.87% | +3.02% | −2.87% | −3.25% | +9.96% | −3.70% |
| multi-2 | −5.07% | −3.37% | +2.45% | −2.18% | −3.14% | −6.09% | −9.66% |
| multi-8 | −5.47% | +3.58% | +10.74% | +4.09% | −1.01% | +26.39% | +5.56% |
| multi-16 | −7.01% | +3.88% | +7.05% | +1.34% | +2.74% | +12.52% | +8.66% |
| skew-8 | −3.81% | +2.45% | +4.55% | +1.65% | +1.67% | +5.26% | +1.44% |

The engine won 136 of 240 roads after balancing launch order.
It processed 211,192 and 224,412 calls per second respectively
when pooling elapsed time. The corresponding whole-road rates were
39,048 and 39,010. The median engine change before balancing was
−7.99% with the old build first and +11.32% with the new one first.
These are local replay timings on a shared nine-CPU Linux host.

### Concurrent follower

The [full-cache replay](../axion-pipeline/bench/erc20-row-log-follower.csv)
covers 384 runs in two launches. Each comparison sums elapsed times from two copies
of each build, with 20,000 transfers per copy. Pool sizes are nine
for execution and eight each for recovery and sealing. All runs
matched the sequential reference, with every sender cached. CPU saved
is one minus candidate CPU divided by reference CPU. The execution
pool includes planning. The table shows paired medians, pooled follower
throughput and the number of follower wins.

| Workload | Engine throughput | Execution CPU saved | Process CPU saved | Follower throughput | Follower pooled | Wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| All ERC-20 | −2.36% | +2.93% | +1.96% | −2.45% | −4.74% | 42/96 |
| blend-erc20 | −9.81% | +2.68% | +1.79% | −9.10% | −29.62% | 6/16 |
| multi-held | −4.01% | +2.39% | +0.70% | −13.55% | −4.27% | 6/16 |
| multi-2 | −6.40% | +2.94% | +1.07% | −2.43% | −2.54% | 7/16 |
| multi-8 | +13.19% | +7.27% | +5.10% | +12.52% | +18.12% | 9/16 |
| multi-16 | +6.64% | +6.30% | +4.74% | +3.78% | +10.33% | 10/16 |
| skew-8 | −5.20% | +1.35% | +1.44% | −4.47% | −17.42% | 4/16 |

Median execution CPU savings were 3.50% and 2.93% in the two launches.
Median follower throughput fell 3.37% and 1.83% respectively. Pooled
throughput fell from 66,636 to 63,477 transfers per second. Wall
timings varied widely even between copies of the same binary. The
median absolute difference divided by the two copies' mean was 34.87%
for the reference and 24.59% for the candidate. The apparent gain on
`multi-8` also changed sign between launches.

The average replay took 300.14 ms before and 315.07 ms after the
changes. Splitting elapsed time into disjoint intervals puts 3.70 ms
of the increase in the engine alone, 2.37 ms in decoding alone,
0.14 ms in their overlap and 8.72 ms outside both. That last interval
includes other work and waiting. We cannot assign it to any one
stage. Execution workers saved 21.19 ms of CPU per replay on average.
These results support keeping the experiment for further study.
They give no evidence of an overall follower speedup.

### Controls

The [additional controls](../axion-pipeline/bench/row-log-controls.csv)
use the same order balancing with four observations per road. Wins
refer to the engine.

| Control | Engine balanced | Engine pooled | Wins | Road balanced | Road pooled |
| --- | ---: | ---: | ---: | ---: | ---: |
| All | +13.87% | +8.90% | 104/160 | +2.07% | −1.73% |
| transfer | +10.83% | +16.23% | 25/40 | −1.54% | −0.48% |
| transfer-hub | +11.14% | −9.04% | 25/40 | −0.52% | −2.98% |
| clob | +3.49% | −0.81% | 21/40 | −1.39% | −8.38% |
| flow-zipf | +33.32% | +16.25% | 33/40 | +13.88% | +4.45% |

The strongest control was `flow-zipf`, which used the ordinary
Block-STM worker for all 80,000 calls across the timed passes.
That path does not use the private log reservation. The median over
all 160 engine ratios for this fixture was +8.88%, with +8.72%
forward and +8.88% in reverse. The order-balanced estimate is much
higher. Each order has only two observations per road, so its
median averages both and can move sharply with a single slow sample.
Across all four controls the paired median was +1.29% in the engine
and −3.38% over the whole road. Larger runs are needed to pin down
the size of the gain on the mixed traffic.

### Reproducing the row and log comparison

Use the [paired road and follower commands](#reproducing-the-shorter-openings-comparison)
with the revisions above. Run three passes in each direction for
the six ERC-20 fixtures and two four-process follower experiments
including both directions. Use two passes in each direction for
`transfer transfer-hub clob flow-zipf`, rebuilding both fixture lists.
All timed runs use ordinary release binaries.

For a separate untimed run, count calls to `View::account_prior` by
row kind, then count full-key hits in `AccountRows::lookup`. In
`Lane::run` sum the length and capacity of successful log vectors
before storing each outcome. Record counter differences across
`plan_for_follow` in the paired frontier harness. Run one forward
pass with both changes disabled and enabled in the instrumented build.
To disable them, leave the view's table unset and skip the reservation.
Hash placement and simultaneous reads can vary the number of hits.

With the [differential checks](#differential-checks), both builds
matched sequential outcomes for 556,000 signed inputs in default
mode and 56,000 in mode 51. They agreed on counts, gas and five hashes
across all 1,224 paired roads. Additional tests cover collisions,
read errors, pending deletions, log changes and reverts.

## Private VM setup and account reads

On the six signed ERC-20 fixtures, 120,000 calls still invoke the VM
once each. The two changes reduce the number of private VM instances
and the work each instance does to record account reads. They keep
[planning concurrent with the parent seal](../axion-pipeline/bench/README.md#when-the-parent-seal-runs-alongside-the-vm).

### What the private lane proves

A lane for a predicted credit starts with the balance that the previous
lane must prove at its end. The first opening comes from the executed
prefix. Every closing value must match, even on an empty range.
A disagreement sends the trial back for replay. The ordered gas check
and the exclusivity checks for all other written slots still apply.

In `cef11dd` the planner caps these ranges at twice the worker count.
For example, a 498-call suffix on nine workers uses 18 ranges up to
28 calls wide, down from 32 ranges up to 16 calls wide. Assignment and
prediction use the same cuts. Independent short groups keep their own
queues. Without a predicted credit the old cap still applies. Wider
ranges amortise setup and check fewer boundaries, but leave less work
to steal if individual calls have very different costs.

In `f07f5a5` the private worker checks account addresses as it loads
them. Each caller is distinct and can only update its own account.
The target can change storage but must leave its account fields fixed.
For those two addresses the lane can skip copying the balance, nonce
and code hash into the validation log. The VM still loads the account
and checks that a cached contract is visible to this transaction.
A read of any other account remains in the log and vetoes the trial.
Registry checks and ordinary multi-version read validation are unchanged.

The new boundary test uses two workers and a suffix of 92 calls.
Opposite adjustments at positions 6 and 26 can cancel in one range.
Moving the second adjustment to 27 invalidates the first closing
balance. A second test logs one account's balance in two versions of
a contract call. Reading the current caller passes. Reading that same
address in the next call on the same VM forces replay. Both tests
check the final result against sequential execution.

### Work per pass

The [untimed counters](../axion-pipeline/bench/private-vm-work.csv)
cover 240 roads. The 623 opening calls and 119,377 verified private
calls are identical in both builds. Count each nonempty queue once
at VM construction and count the predicted balances on those queues.
The account columns count successful private address checks, one
sender and one contract per call here. A contract with a different
access pattern can give different counts.

| Work item | Before | Both changes | Reduction |
| --- | ---: | ---: | ---: |
| Private VM instances | 6,364 | 4,338 | 31.84% |
| Predicted balances on nonempty queues | 6,815 | 3,870 | 43.21% |
| Full read records for these two accounts | 238,754 | 0 | 100% |

On `multi-16` there were no predicted boundaries, so both versions
built 640 private VMs. On `multi-2` that count fell from 1,275 to 720.

### Isolated execution

The [7,200 paired timings](../axion-pipeline/bench/private-vm-roads.csv)
cover three separate comparisons. Each uses the same reference
at `1b7349f`, nine execution workers, six ERC-20 fixtures and four
controls. Each road has three observations per build order. The
balanced ratio is the geometric mean of the two order-specific
medians on each road, followed by the median across roads. Pooled
throughput divides total reference time by total candidate time.
Each percentage reports the change from the reference.

| Change and inputs | Engine balanced | Engine pooled | Engine wins | Whole road balanced | Whole road pooled | Road wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ranges only, ERC-20 | +2.10% | +5.70% | 145/240 | +0.78% | +0.28% | 146/240 |
| Reads only, ERC-20 | +2.79% | +6.31% | 155/240 | +0.48% | −1.79% | 130/240 |
| Both, ERC-20 | +2.72% | +10.36% | 167/240 | +0.96% | +3.85% | 143/240 |
| Both, controls | +2.60% | +7.41% | 91/160 | +1.50% | +3.54% | 102/160 |

Each of the six fixtures had a positive balanced engine median with
both changes, from +0.98% on `multi-8` to +5.04% on `blend-erc20`.
Removing any one fixture gave an engine median between +2.20% and
+3.28%. The whole road lost 0.40% on `multi-8`. All three comparisons
had zero ERC-20 discards, retries, reruns and fallbacks in both builds.

The two changes do not add linearly. The controls also moved and
a few slow observations strongly affected pooled ratios. The VM
counts provide firmer evidence of work saved than the timing
differences provide of its magnitude.

### Concurrent follower

The [range-only run](../axion-pipeline/bench/private-ranges-follower.csv)
and [two separate launches with both changes](../axion-pipeline/bench/private-vm-follower.csv)
keep the pools at 9/8/8, ordinary engine, full sender cache. The
[duplicate process method](../axion-pipeline/bench/README.md#reproducing-the-account-and-sealing-comparisons)
sums two copies per arm within each comparison. CPU savings use
one minus candidate time divided by reference time. Execution CPU
covers the worker pool, including work outside the VM.

| Comparison | VM median | VM pooled | Execution CPU saved | Process CPU saved | Follower median | Follower pooled | Follower wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ranges only | +1.40% | +4.34% | −0.11% | −0.29% | +0.67% | −0.61% | 25/48 |
| Both, launch 1 | +1.54% | +1.23% | +1.25% | +2.08% | +0.68% | +1.80% | 25/48 |
| Both, launch 2 | −1.96% | +2.16% | +0.58% | +0.00% | −1.17% | +0.61% | 23/48 |
| Both, combined | −0.23% | +1.70% | +1.12% | +1.37% | −0.17% | +1.20% | 48/96 |

Across the two launches, mean wall time per 20,000 transfers fell
from 131.24 to 129.69 ms. Pooled throughput rose from 152,391 to
154,212 transfers per second in this cached replay. The median wall
time gap between duplicate copies of a build was 10.73% for the
reference and 13.62% for the candidate, measured relative to their
mean. The sign of the follower median changed between launches.
These results support a small CPU saving. They give no clear evidence
of higher end-to-end throughput.

All 576 replays here and 384 sealing controls matched the same
sequential gas and hash references for each of the 240 roads.

### Reproducing the private VM measurements

Use the [signed road commands](#reproducing-the-shorter-openings-comparison)
with `FOLLOW_PLAN=1`, engine 1, three passes and nine execution workers.
Use `blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8 transfer transfer-hub clob flow-zipf`.
Reverse both fixture and binary order for the second half. Compare
`1b7349f` with `cef11dd` for ranges and `f07f5a5` for both. To measure
only the account reads, apply the change from `cef11dd` to `f07f5a5`
on top of the reference. For the work counters, take one pass over
just the six ERC-20 inputs. Count nonempty queues and their boundaries
in `Lane::run` and both accepted addresses separately at the two
`MemoryDb::basic` observation sites. Disable counters for all timings.

For the follower, use the [seal control environment](../axion-pipeline/bench/README.md#reproducing-the-seal-controls)
and the pipeline test binary at `24a05f1` as `BASE`. Set `TEST` to the
binary at `f07f5a5`. For the range-only comparison use `cef11dd` in
place of `TEST` and a single launch. All comparisons retain nine
execution, eight recovery and eight sealing workers.

```sh
bench=crates/axion-pipeline/bench
for launch in 1 2; do
  python3 -B "$bench/pool_controls.py" "$BASE" "private-vm-$launch" --candidate-binary "$TEST"
done
```

For separate [differential checks](#differential-checks), set
`CHECK_OUTPUT=1`. Both versions matched sequential outcomes and
agreed on counts, gas and the application, legacy, state, BUD and
receipt hashes across 1,336 paired roads. The 668,000 signed inputs
include 556,000 in mode 1 and 56,000 each in modes 51 and 52.
The latter two use the same three flow fixtures (`flow-holdout`,
`flow-zipf`, `flow-tail`).

## Reusing two-word hashes in the interpreter

The token program reads and writes two balances per transfer. To locate
each balance it hashes the same 64 bytes twice. In `6703f71` each
BlockSTM revm worker keeps the two most recent distinct 64-byte inputs
and their digests on its thread. Revisiting an input keeps it across
the next replacement. The bound is independent of the number of
contracts and calls.

Only a match on **all 64 bytes** can reuse a digest. The same bytes
at another address or in a different call give the same digest.
Nothing about the storage value follows from this equality. Every
load and write still goes through the journal and the usual state
checks. The VM runs the same code, including every KECCAK256.

The worker replaces just that instruction's function pointer.
The interpreter charges the existing static cost. For two words the
handler then pops the offset, charges for both words, checks the
offset and expands memory before reading the current frame. Hits
pay the full cost. For any other length or a short stack the worker
calls revm's handler directly. Sequential execution still uses the
original instruction table. The other interpreter is unchanged.

### Measured reuse

The [opcode counts](../axion-pipeline/bench/interpreter-hashes.csv)
come from an untimed pass over 500-transaction roads. The six token
fixtures had 623 opening calls and 119,377 verified private calls.
Each private call reached the handler four times. The opening calls
ran on the sequential path and are outside the counts. The hit rate
can change with work placement.

| Fixture | Two-word hashes | Reused | Hit rate | Computed |
| --- | ---: | ---: | ---: | ---: |
| ERC-20 | 477,508 | 317,483 | 66.49% | 160,025 |
| blend-erc20 | 79,572 | 46,829 | 58.85% | 32,743 |
| multi-held | 79,460 | 44,762 | 56.33% | 34,698 |
| multi-2 | 79,580 | 49,702 | 62.46% | 29,878 |
| multi-8 | 79,600 | 58,152 | 73.06% | 21,448 |
| multi-16 | 79,680 | 59,138 | 74.22% | 20,542 |
| skew-8 | 79,616 | 58,900 | 73.98% | 20,716 |
| transfer | 0 | 0 | n/a | 0 |
| transfer-hub | 0 | 0 | n/a | 0 |
| clob | 159,360 | 0 | 0.00% | 159,360 |
| flow-zipf | 289,107 | 57,944 | 20.04% | 231,163 |

### Paired execution times

The [road observations](../axion-pipeline/bench/interpreter-roads.csv)
compare `2132367` with the two-entry cache in two launches. Each
launch includes 40 roads per fixture and three measurements in each
build order. For each road within a launch, take the geometric mean
of the two order-specific median time ratios. The balanced result is
the median across those road and launch pairs. Pooled throughput
divides total reference time by total candidate time. A win means a
balanced ratio above one.

| Fixture | Engine balanced | Engine pooled | Engine wins | Whole road balanced | Whole road pooled | Road wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ERC-20 | +10.88% | +11.51% | 434/480 | +1.73% | +1.59% | 316/480 |
| Controls | +4.02% | +5.60% | 233/320 | +1.65% | +1.83% | 212/320 |
| blend-erc20 | +8.49% | +6.43% | 69/80 | +1.16% | +0.76% | 44/80 |
| multi-held | +9.25% | +15.80% | 66/80 | +1.31% | +1.37% | 51/80 |
| multi-2 | +10.58% | +8.64% | 72/80 | +1.30% | −2.07% | 53/80 |
| multi-8 | +12.61% | +14.18% | 75/80 | +2.74% | +4.18% | 59/80 |
| multi-16 | +13.33% | +10.35% | 79/80 | +3.46% | +0.27% | 55/80 |
| skew-8 | +11.69% | +13.87% | 73/80 | +1.84% | +5.49% | 54/80 |
| transfer | +2.16% | +5.84% | 51/80 | +0.49% | +2.06% | 46/80 |
| transfer-hub | +2.73% | −6.03% | 47/80 | +1.54% | −1.36% | 51/80 |
| clob | +3.40% | +4.17% | 66/80 | +2.06% | +2.08% | 58/80 |
| flow-zipf | +6.73% | +7.70% | 69/80 | +2.85% | +3.07% | 57/80 |

The separate ERC-20 engine medians were +10.23% and +11.80%.
Omitting any one token fixture gives a combined median between
+10.56% and +11.52%. Whole-road medians were +1.73% and +1.68%.
All runs on these six fixtures had zero discarded calls, retries,
reruns and fallbacks. The two native transfer controls do no work
in this handler, yet their timings moved too. They illustrate the
limits of assigning every difference between builds to this change.

Two additional trials in the same CSV use the first cache build as
their reference, with six fixtures each. Combining PUSH2 with a
following JUMP or JUMPI and consuming the destination marker when
present gave +0.91% in the engine and −0.09% on the road. Indexing
32 entries by the low bytes of the two words gave −1.34% and −0.37%.
We kept the two-entry cache and the ordinary jump instructions.

### Isolating the instruction replacement

A [single executable](../axion-pipeline/bench/interpreter-same-build.csv)
ran each fixture with the original and the replacement instruction.
Both processes used the same compiler output. They alternated on each
road as above. Each observation measures four consecutive engine calls
on identical decoded transactions and state, including dropping their
outputs. These are warm repeats. The subsequent ordinary execution
provides the outcome for the road and is outside this timer.

| Fixture | Throughput balanced | Throughput pooled | Faster | CPU saved balanced | CPU saved pooled | Lower CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ERC-20 | +9.16% | +9.52% | 209/240 | +12.41% | +12.62% | 237/240 |
| Controls | +0.96% | +1.36% | 87/160 | +1.18% | +3.09% | 98/160 |
| blend-erc20 | +8.21% | +8.14% | 36/40 | +11.96% | +11.23% | 40/40 |
| multi-held | +6.16% | +9.74% | 35/40 | +9.48% | +10.89% | 39/40 |
| multi-2 | +7.91% | −1.87% | 28/40 | +10.99% | +8.19% | 38/40 |
| multi-8 | +10.47% | +14.08% | 34/40 | +14.16% | +15.90% | 40/40 |
| multi-16 | +10.31% | +13.16% | 38/40 | +13.97% | +15.73% | 40/40 |
| skew-8 | +11.40% | +15.68% | 38/40 | +13.70% | +14.06% | 40/40 |
| transfer | +1.92% | +4.37% | 24/40 | +1.48% | +3.63% | 29/40 |
| transfer-hub | +1.06% | +5.92% | 24/40 | +1.30% | +2.66% | 24/40 |
| clob | −1.41% | −3.33% | 17/40 | −0.12% | −1.33% | 19/40 |
| flow-zipf | +0.89% | +3.31% | 22/40 | +2.77% | +4.93% | 26/40 |

The two-entry handler used less process CPU on 237 of the 240
token roads. The pooled result for `multi-2` was slower despite
the CPU saving. The two native transfer rows do not call the
handler. Their spread gives a sense of the remaining noise.

The order book had no hits. To measure the cost of a miss we
repeated just that fixture in [two additional launches](../axion-pipeline/bench/interpreter-order-book.csv).
Over all three launches the balanced median throughput change was
+0.02% with 61 wins in 120 comparisons. Pooled throughput fell
2.55%. Median process CPU fell 0.28% but total CPU rose 0.50%.
There is a possible cost on workloads without reuse. The median
alone gives little reason to introduce another runtime policy.

To reproduce this diagnostic, use a temporary build of the candidate.
Guard only the replacement in `Block::evm_with_slots` with a
process-wide `OnceLock<bool>` set from the presence of `HASH_CACHE`.
In the frontier engine-1 arm, before reading any counters, call
`self.stm.execute(env, txs, state, natives)` four times and drop each
black-boxed output. Use `Instant` and Linux `CLOCK_PROCESS_CPUTIME_ID`
around the four calls. Run two copies of that executable with the
variable unset and set, respectively. Follow the same paired launch
and reversal procedure. The diagnostic switch and timing loop are
absent from the normal worker.

### Concurrent follower

The [384 signed replays](../axion-pipeline/bench/interpreter-follower.csv)
use the ordinary engine and full sender cache, with nine execution,
eight recovery and eight sealing workers. Each comparison sums two
processes per build for a single fixture, pass and direction. The
table reports medians of the paired changes, except that pooled
throughput sums times before dividing. CPU saved is one minus
candidate CPU time divided by reference CPU time.

| Launch | Engine throughput | Execution CPU saved | Process CPU saved | Follower | Follower pooled | Follower wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | +13.72% | +9.53% | +5.63% | +6.20% | +6.07% | 33/48 |
| 2 | +6.95% | +8.05% | +4.31% | +0.44% | +1.63% | 26/48 |
| Combined | +11.39% | +8.60% | +4.70% | +2.96% | +3.90% | 59/96 |

Execution CPU fell in 81 of 96 comparisons and includes work on that
pool outside the engine. Mean engine time per 20,000 transfers fell
from 57.65 to 52.55 ms. Planning outside the engine averaged 54.55
and 54.52 ms respectively. The share of engine time overlapping the
parent seal was 17.2% in both builds.

Mean wall time fell from 129.39 to 124.54 ms, giving 154,571 and
160,598 transfers per second in this cached replay. The gain varied
between launches. On `multi-8` follower throughput fell 0.60% at
the median and 3.08% pooled. On `skew-8` it rose 2.68% at the
median and fell 0.84% pooled. The CPU saving is more consistent
than the change in follower throughput. These are local replay
measurements and exclude networking and consensus.

### Reproducing the interpreter comparison

Use the [paired road setup](#reproducing-the-private-vm-measurements)
with release frontier builds of `2132367` and `6703f71`. The first
launch used the same two-entry policy with an explicit reborrow on
the non-64-byte fallback. The repeat used the final handler. Run
three passes in each direction and restore the original build labels
after swapping executables. To count the work separately, take one
pass. Record differences across `BlockStm::execute` for entries into
the new handler, successful two-word memory reads, and full-key hits.
Leave counters out of timed builds.

For the concurrent run, set `BASE` and `TEST` to the corresponding
release pipeline test binaries. Use the same signed fixtures as in
the [opening comparison](#reproducing-the-shorter-openings-comparison).

```sh
bench=crates/axion-pipeline/bench
out=$(mktemp -d)
export AXION_FOLLOW_OVERLAP_TIME=1 AXION_FOLLOW_SEAL_TIME=1 AXION_FOLLOW_POOL_TIME=1
export AXION_FOLLOW_BENCH=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8)
export AXION_FOLLOW_BENCH=${AXION_FOLLOW_BENCH%,}
for run in 1 2; do
  python3 -B "$bench/pool_controls.py" "$BASE" "$out/run-$run" --candidate-binary "$TEST"
done
```

The opcode tests compare complete stack, gas tracker, memory and
status with a stock interpreter step. They cover every byte of the
key, eviction, unaligned reads, other lengths, short stacks, gas
thresholds and offsets that fail conversion or memory expansion.

Separate [differential checks](#differential-checks) with
`CHECK_OUTPUT=1` covered 1,336 paired roads of 500 signed inputs.
There were 556,000 inputs in the default engine and 56,000 each
in modes 51 and 52. Both versions matched sequential transaction
outcomes and agreed on counts, gas and the application, legacy,
state, BUD and receipt hashes. All 384 follower replays matched
the same sequential references for the six fixtures.

## Private storage journals

Compared with `4e3f357`, revision `483836b` reduces the storage that
private lanes reserve for VM accesses and the space used to check
slot ownership. The interpreter, undo journal, gas, refunds and
sequential reference are unchanged.

A range with predicted balance slots reserves one entry per call plus
one per predicted key. The previous reservation was eight per call.
This estimate only sizes the allocation. A call can read or write as
many additional slots as before. Lanes without predictions keep their
previous reservation.

After all workers finish, certification borrows the key of each slot
and, for a writer, its final value. The lane maps stay alive and
immutable through the sort. Ordering and equality compare all 256
bits of the key. A read-only slot carries no value in the sort, even
if a reverted call was its only reader. A write of zero carries a
value. Equal keys can occur in multiple lanes only when every
occurrence is a read. Each predicted balance still has one writer
representing its checked closing value.
An independent lane reading that balance invalidates the trial.

### Allocation measurements

One [untimed pass](../axion-pipeline/bench/storage-journal-capacity.csv)
covered 240 token roads. The 2,646 nonempty lanes with predictions
ran 64,564 calls and seeded 3,870 balances. Their maps held 82,913
entries before removing those balances. The new maps grew
during execution in 146 lanes (5.52%). The other 1,692 nonempty
lanes had no predictions.

| ERC-20 work | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| Entries requested on predicted lanes | 516,512 | 68,434 | 86.75% |
| Initial map capacity on those lanes | 564,760 | 122,682 | 78.28% |
| Final map capacity on those lanes | 564,760 | 125,972 | 77.69% |
| Bytes per sort entry on this host | 72 | 16 | 77.78% |
| Bytes for 142,667 sort entries across all lanes | 10,272,024 | 2,282,672 | 77.78% |

Map capacity is the sum of `HashMap::capacity()` over those lanes.
Sort bytes count the elements of the temporary array. These totals
accumulate over a pass and give no measure of peak process memory.
The order book had no predicted lanes and 159,360 sort entries.
The native transfers and mixed control never used this check.

### Isolating the changes

Each [trial](../axion-pipeline/bench/storage-journal-trials.csv)
compared two settings of one executable on the same roads, using the
[four-call timing loop](#isolating-the-instruction-replacement).
Positive CPU numbers mean less process CPU time. Each ERC-20 row
summarises 1,440 pairs over 240 roads. The trials have separate
controls and their gains cannot be added.

| ERC-20 trial | Engine balanced | Engine pooled | CPU saved balanced | CPU saved pooled |
| --- | ---: | ---: | ---: | ---: |
| Direct warm SSTORE on touched accounts | +0.24% | −0.19% | +0.83% | +0.49% |
| Defer empty caller bytecode | +0.07% | +2.07% | +0.15% | +1.01% |
| Smaller initial reservation alone | +0.84% | +3.14% | +1.10% | +1.82% |
| Merge senders concurrently with certification | −0.88% | −1.74% | −2.05% | −2.17% |
| Sort pointers after draining lane maps | +1.56% | −1.27% | +0.48% | −0.36% |
| Smaller reservation and direct borrowing | +1.66% | −0.04% | +1.15% | +0.59% |

Only the last row is in the worker. In the [paired observations](../axion-pipeline/bench/storage-journal-same-build.csv)
the candidate used less CPU on 148 of 240 token roads. Control
throughput rose 1.26% at the balanced median while CPU rose 0.01%.
On the order book pooled throughput fell 0.09% and CPU rose 0.62%.
The allocation reduction is clearer than the effect on speed.

### Release builds

Two [paired launches](../axion-pipeline/bench/storage-journal-roads.csv)
used the same build ordering and [balanced ratios](#paired-execution-times)
as the interpreter study. Engine throughput on ERC-20 changed by
−1.54% in the first launch and +0.15% in the second. Both builds
verified the same 119,377 private calls per pass, with no discards,
fallbacks, retries or reruns on the six token fixtures.

| Workload | Engine balanced | Engine pooled | Whole road balanced | Whole road pooled |
| --- | ---: | ---: | ---: | ---: |
| ERC-20 | −0.73% | +1.75% | +0.28% | +0.15% |
| Order book | −0.13% | −0.21% | +0.42% | −0.95% |
| All four controls | −0.22% | −3.46% | +0.26% | −1.32% |

The ERC-20 engine was faster on 227 of 480 road and launch pairs.
The whole road was faster on 261. The data support treating the
whole-road result as flat. Even the mixed control, which never
entered the ownership sort, lost 4.30% pooled on the whole road.

### Concurrent replay

The [concurrent follower](../axion-pipeline/bench/storage-journal-follower.csv)
ran with a full sender cache and nine execution, eight recovery and
eight sealing workers. Each launch has 48 comparisons. A comparison
uses two processes per build on the same 20,000 signed transfers.
These measurements exclude networking and consensus.

| Launch | Engine median | Execution CPU saved | Process CPU saved | Follower median | Follower pooled | Follower wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | +5.03% | +1.38% | +1.19% | +1.05% | +1.13% | 26/48 |
| 2 | −0.03% | −0.90% | −0.90% | −0.93% | +0.29% | 21/48 |
| Combined | +1.67% | −0.19% | +0.14% | −0.20% | +0.70% | 47/96 |

Mean wall time per 20,000 transfers went from 116.39 to 115.58 ms
(171,833 to 173,041 transfers per second pooled). The mean engine
time fell from 49.69 to 48.55 ms. Planning outside the engine rose
from 50.76 to 51.42 ms. Execution CPU rose by 0.20% pooled.

Results varied by fixture. Follower throughput rose 7.74% pooled
on `skew-8` and fell 5.49% on `multi-held`. Omitting one fixture at
a time gave a pooled change between −0.71% and +2.11%. Even two
processes running the same build had a median absolute gap of 9.73%
on the reference and 12.08% on the candidate, measured relative
to the pair's mean wall time. We kept the change for its lower
storage requirements. There is no clear follower speedup here.

### Reproduction and checks

Use the [interpreter comparison](#reproducing-the-interpreter-comparison)
with `4e3f357` and `483836b`, keeping the two-entry digest cache
enabled in both. For capacity counts, replay one pass of the ten
fixtures with each reservation policy. Count requested size, capacity
after seeding and capacity just before boundary removal on lanes with
predictions. Count sort entries including the final closing values.
For the same-build comparison, switch only the reservation policy and
the sort input between the two revisions. The timing loop stays
outside the release builds.

The ownership test exercises both sides of the parallel sort threshold.
It checks equal keys at distinct addresses, shared reads, explicit
zero writes and both read/write and write/write conflicts. The
existing adjacent-queue test adds 48 extra storage reads beyond the
predicted balances.

The [differential checks](#differential-checks) used `CHECK_OUTPUT=1`
on 556,000 signed inputs in the default engine and 56,000 each in
modes 51 and 52. Both builds matched the sequential outcomes and
agreed on gas, counts and all five output hashes. All 384 follower
replays matched their sequential references.

## Reproduction

Use the [signed fixture generator](../axion-giga/examples/frontier/README.md#reproduction)
and the [two-checkout build](../axion-flat-state/README.md#reproduce).
Build each revision in a separate target directory. Set `OLD` and `NEW`
to the respective release `frontier` binaries. The first comparison uses
`8eb050e` and `009e5d8`. The second uses `009e5d8` and `b007e95`. Set `LOADS`
to the fixture root and run from the repository root.

```sh
set -eu
lab=crates/axion-giga/examples/frontier
out=$(mktemp -d)
export RAYON_NUM_THREADS=8
unset CHECK_OUTPUT RECOVERY_ONLY
run_pair() {
    name="$out/$1"
    passes=$2
    shift 2
    files=""
    for item in "$@"; do
        files="${files:+$files,}$LOADS/$item"
    done
    nice -n 19 python3 -B "$lab/stages.py" "$OLD" "$NEW" "$files" 20000 500 8 "$passes" 1 > "$name.csv"
    python3 -B "$lab/stages_report.py" "$name.csv" > "$name-report.csv"
}
# Account reuse and version lists
run_pair contracts 2 erc20-disjoint erc20-shared erc20-transfer clob clob-shared
run_pair contracts_rev 2 clob-shared clob erc20-transfer erc20-shared erc20-disjoint
run_pair mixed 2 flow-holdout flow-zipf flow-tail
run_pair mixed_rev 2 flow-tail flow-zipf flow-holdout
```

With `OLD` and `NEW` now set to `009e5d8` and `b007e95`, run

```sh
run_pair hot 2 erc20-shared clob-shared
run_pair hot_rev 3 clob-shared erc20-shared
run_pair flows 2 flow-holdout flow-zipf flow-tail
run_pair flows_rev 2 flow-tail flow-zipf flow-holdout
run_pair extra 2 flow-cross flow-shift mix-erc20 mix-clob
```

Pool pairs from both fixture orders before taking medians. Use
`stages_report.read_pairs` and compute `100 * (new / old - 1)` per pair.
The following prints the road count, both median changes and the two
abort counts for each workload and suite.

```sh
PYTHONPATH="$lab" python3 -B - "$out" <<'PY'
from pathlib import Path
from statistics import median
import sys
from stages_report import read_pairs

root = Path(sys.argv[1])
for group in ("contracts", "mixed", "hot", "flows", "extra"):
    data = {}
    for suffix in ("", "_rev"):
        path = root / (group + suffix + ".csv")
        if path.exists():
            for name, old, new in read_pairs(path):
                data.setdefault(name, []).append((old, new))
    if not data:
        continue
    data["all"] = [pair for rows in data.values() for pair in rows]
    for name, rows in data.items():
        changes = [100 * (median(b[key] / a[key] for a, b in rows) - 1)
                   for key in ("engine", "wall")]
        counts = [sum(x["reruns"] for x in side) for side in zip(*rows)]
        print(group, name, len(rows), *(round(c, 1) for c in changes), *counts)
PY
```

For the additional outcome check, run a separate pass with
`CHECK_OUTPUT=1` and exclude it from the performance comparison.
For the instrumented counts, time `Block::work` and `handler.run` per
worker in a disposable build. Count `worker.execute` attempts and
`memory.record` calls in `try_execute`. The diagnostic run used the
three ERC-20 fixtures, both order books and the mixed holdout.

### Shared contract calls

For the scheduling comparison set `OLD` to the `407ab46` binary and
`NEW` to `6fa3d86`. Keep the `run_pair` function and environment above.
Use the existing order-flow fixtures and generate the extra schedules
from the same pinned inputs. Set `SEI_LOAD` to the pinned checkout.

```sh
python3 -B "$lab/markets.py" "$SEI_LOAD" "$LOADS"
python3 -B "$lab/blend.py" "$LOADS" "$LOADS"
python3 -B "$lab/blend.py" "$LOADS" "$LOADS/holdout" --holdout
run_pair calls 1 erc20-shared clob-shared clob-2 clob-4 clob-8 flow-cross flow-shift \
    flow-holdout flow-zipf flow-tail clob erc20-disjoint erc20-transfer blend-clob blend-erc20
run_pair calls_rev 1 blend-erc20 blend-clob erc20-transfer erc20-disjoint clob \
    flow-tail flow-zipf flow-holdout flow-shift flow-cross clob-8 clob-4 clob-2 clob-shared erc20-shared
run_pair hold 1 holdout/blend-clob holdout/blend-erc20
run_pair hold_rev 1 holdout/blend-erc20 holdout/blend-clob
```

The following pools the two blend schedules by fixture name. It prints
road count, old and new fallbacks, new direct sequential choices, new
discarded prefix transactions, old and new validation aborts, and median
percentage changes in engine and whole-road duration.

```sh
PYTHONPATH="$lab" python3 -B - "$out/calls.csv" "$out/calls_rev.csv" "$out/hold.csv" "$out/hold_rev.csv" <<'PY'
from pathlib import Path
from statistics import median
import sys
from stages_report import read_pairs

def result(pair):
    a, b = zip(*pair)
    def total(side, key):
        return sum(r[key] for r in side)
    def med(key):
        return 100 * (median(y[key] / x[key] for x, y in pair) - 1)
    print(len(pair), total(a, "fallback"), total(b, "fallback"),
          len(pair) - total(b, "action"), total(b, "discarded"),
          total(a, "reruns"), total(b, "reruns"),
          round(med("engine"), 1), round(med("wall"), 1))

rows = {}
for path in sys.argv[1:]:
    for name, old, new in read_pairs(Path(path)):
        rows.setdefault(name, []).append((old, new))
for name, pair in rows.items():
    print(name, end=" ")
    result(pair)
PY
```

For the separate `CHECK_OUTPUT=1` pass use the first fixture order,
adding `transfer`, `transfer-one`, `transfer-tight`, `transfer-hub`,
`transfer-fan`, `transfer-hub-wide`, `mix-clob`, `mix-erc20` and
`erc20-switch`. Keep the two holdout blends in their own invocation.
Repeat the three `flow-holdout`, `flow-zipf` and `flow-tail` fixtures
with arm 51 as a check on the separate research schedule.

For the [overlapped follower](../axion-pipeline/bench/README.md#reproduce-the-comparison)
use the same two revisions, `ENGINE=1` and the mimalloc builds.
Use `PROFILES=100 PASSES=6` with `clob-shared,clob-4,flow-cross,clob`
and `PROFILES=0 PASSES=4` with `clob-shared,clob-4`. Prefix every
fixture with `$LOADS/`. For each setting, repeat with both the fixture
order and the binaries reversed. Restore the baseline and candidate
labels before pooling pairs.

For the longer private control run `run_pair control 4 erc20-disjoint clob`
with the same two frontier binaries. To compare the new scheduler with
the reference VM in the same binary, run

```sh
files="$LOADS/clob-shared,$LOADS/clob-2,$LOADS/clob-4,$LOADS/clob-8,$LOADS/flow-cross,$LOADS/clob"
PAIRED=1 nice -n 19 "$NEW" "$files" 20000 500 8 2 0,1 > "$out/reference.csv"
```

Match on fixture, repetition and road number. For each fixture, take
the median of the per-road ratio of arm 0 time to arm 1 time.

### Replaying private books

Use `7f41556` as `NEW` and repeat with `6fa3d86` and `407ab46`
as `OLD`. Use the same `run_pair` and the per-road median calculation
above. Run `run_pair private 4 clob`. Against `6fa3d86`, also run
`run_pair controls 2 clob-shared clob-4 flow-cross mix-clob erc20-shared`
and repeat in reverse fixture order with a new output name.
For the reference comparison, set `files="$LOADS/clob"` in the paired
arm 0 and 1 command above.

Use the same follower setup on `$LOADS/clob` with `ENGINE=1`,
`PROFILES=100` and both `PASSES=8` and `PASSES=16`. For each setting,
run both binary orders and pool the results after restoring labels.
For the cold comparison, use `PROFILES=0 PASSES=4` in both orders.

### Replaying short and skewed queues

Use `bd5bb30` for `OLD` and `e7d59b4` for `NEW`. The two builds have
identical instrumentation. Generate the two extra orders by shuffling
each full set of signed frames once and retaining its own genesis.

```sh
PYTHONPATH="$lab" python3 -B - "$LOADS" <<'PY'
from pathlib import Path
from reproduce import signed
from random import Random
import sys
root = Path(sys.argv[1])
for label in ("flow-tail", "flow-zipf"):
    source = root / label
    out = root / ("shuffle-" + label)
    frames = signed(source)
    Random(431582).shuffle(frames)
    out.mkdir(exist_ok=True)
    for file, data in [("genesis.txt", (source / "genesis.txt").read_bytes()),
                       ("txs.bin", b"".join(frames))]:
        path = out / file
        if not path.exists():
            path.write_bytes(data)
        assert path.read_bytes() == data
PY
run_pair queues 2 flow-tail flow-zipf flow-holdout
run_pair queues_rev 2 flow-holdout flow-zipf flow-tail
run_pair shuffled 1 shuffle-flow-tail shuffle-flow-zipf
run_pair other 1 flow-shift flow-cross clob-4 clob-8 clob erc20-disjoint erc20-shared
run_pair other_rev 1 erc20-shared erc20-disjoint clob clob-8 clob-4 flow-cross flow-shift
```

Swap `OLD` and `NEW` and repeat `other` and `other_rev` with two passes
per order and distinct output names. Restore the labels before pooling.
Use the previous paired calculation and sum `reruns`, `retried` and
`staged` on each side. Run the separate `CHECK_OUTPUT=1` pass on the
26 schedules above and on the shuffled fixtures. Repeat the three
order-flow schedules with road sizes 250 and 1,000.

For the follower use the original `11bf32b` and `e7d59b4` mimalloc
builds with `ENGINE=1 PROFILES=100 PASSES=6`, first in the order of
`queues` and then in reverse fixture and binary order. Add a separate
run of `flow-zipf` alone with `PASSES=10` in each binary order. Pool
the pairs after restoring the labels.

### Replaying successful calls

Use frontier builds of `dd5f0f6` and `420bb9a` as `OLD` and `NEW`.
The engine code in the older build matches `8caf4ff`. Use the same
500-transaction road size and eight workers as above.

```sh
run_pair calls_fast 2 flow-zipf flow-tail erc20-disjoint clob-8 flow-cross
run_pair controls_fast 1 clob clob-4 flow-holdout transfer transfer-one erc20-shared
original=$OLD
OLD=$NEW
NEW=$original
run_pair calls_swap 2 flow-cross clob-8 erc20-disjoint flow-tail flow-zipf
run_pair controls_swap 1 erc20-shared transfer-one transfer flow-holdout clob-4 clob
```

Restore the build labels in the two swapped files before pooling.
For outcome checks use a separate `CHECK_OUTPUT=1` pass over the 26
schedules and another on arm 51 for the three mixed fixtures.

Use the same revisions for the
[paired follower replay](../axion-pipeline/bench/README.md#time-inside-the-engine).
Set `AXION_FOLLOW_ENGINE_TIME=1 ENGINE=1 PROFILES=100 ROAD=500` and use
eight workers in each pool. Supply the full paths of `flow-zipf`,
`flow-tail` and `erc20-disjoint`, then reverse both fixture and binary
order. Use `PASSES=6` and `PASSES=10` in each direction with the default
test allocator. For the [mimalloc variant](../axion-flat-state/README.md#reproduce),
also use ten and six passes in each direction. Match raw samples by fixture,
profile, mode and pass, restoring labels before pooling.

For the diagnostic worker profile on `8caf4ff`, time `Block::work`,
`handler.run`, `memory.record`, `Block::validate` and
`self.slots.load` using per-worker counters reset on entry to
`Block::work`. Split successful slot reads by the returned `from_pre`
flag. Time `memory.changes()` separately inside `Block::finish` and
divide each duration by that road's engine time. Run one pass of
the five `calls_fast` fixtures outside the paired measurements.

### Replaying ERC-20 transfers

Use the frontier binaries before and after the change as `OLD` and
`NEW`. Use the fixture generator above and the within-road
`blend-erc20` fixture. Derive the partial-balance control from the
one-unit transfer fixture by doubling the initial token balances.
This keeps every signed transaction unchanged.

```sh
set -eu
out=$(mktemp -d)
dest="$LOADS/partial-disjoint"
mkdir "$dest"
cp "$LOADS/erc20-disjoint/txs.bin" "$dest/"
sed '/^S /s/1$/2/' "$LOADS/erc20-disjoint/genesis.txt" > "$dest/genesis.txt"
lab=crates/axion-giga/examples/frontier
export RAYON_NUM_THREADS=8 FOLLOW_PLAN=1
unset CHECK_OUTPUT RECOVERY_ONLY
forward="$LOADS/erc20-disjoint,$dest,$LOADS/erc20-shared,$LOADS/erc20-transfer,$LOADS/blend-erc20"
reverse="$LOADS/blend-erc20,$LOADS/erc20-transfer,$LOADS/erc20-shared,$dest,$LOADS/erc20-disjoint"
python3 -B "$lab/stages.py" "$OLD" "$NEW" "$forward" 20000 500 8 2 1 > "$out/forward.csv"
python3 -B "$lab/stages.py" "$NEW" "$OLD" "$reverse" 20000 500 8 2 1 > "$out/reverse.csv"
```

Swap the build labels back in the second CSV. For each fixture and
timer, take the median of the individual paired elapsed-time changes
across both orders. Run a separate untimed pass with
`CHECK_OUTPUT=1` for direct comparison with sequential VM outcomes.

For the [paired follower](../axion-pipeline/bench/README.md#time-inside-the-engine),
use the same test harness on both revisions. Copy the bulk-priority
initialisation to the reference test. We built the release test with
`pq` and mimalloc, fixed the test to mode 1 without the experimental
engine, and seeded the local admission cache with
`keep(tx.tx().hash, tx.tx().sender, 1)` on both revisions. Count
`senders_taken` in place of `forwarded_senders_taken`. Set
`AXION_FOLLOW_BULK=1 AXION_FOLLOW_ENGINE_TIME=1 ENGINE=1 ROAD=500 PROFILES=0,100 PASSES=4`.
Use eight workers in each pool. Start with `erc20-disjoint`,
`erc20-shared`, `erc20-transfer` and `partial-disjoint`. Reverse
both builds and fixtures for the second run. Repeat with
`erc20-shared` and `partial-shared`, deriving the latter from
`erc20-shared` in the same way as the partial-balance control above.

For the shared balance comparison use `85507c6` and `870b45f` with
the same settings. After creating `partial-shared`, run

```sh
forward="$LOADS/erc20-shared,$LOADS/partial-shared,$LOADS/mix-erc20,$LOADS/erc20-switch"
reverse="$LOADS/erc20-switch,$LOADS/mix-erc20,$LOADS/partial-shared,$LOADS/erc20-shared"
python3 -B "$lab/stages.py" "$OLD" "$NEW" "$forward" 20000 500 8 3 1 > "$out/shared.csv"
python3 -B "$lab/stages.py" "$NEW" "$OLD" "$reverse" 20000 500 8 3 1 > "$out/shared-reverse.csv"
```

For the follower set `PASSES=6` in each direction and use only
`erc20-shared` and `partial-shared`. For the overflow checks use the
first 500 unit transfers in `erc20-shared`. Set the recipient's initial
token balance to `U256::MAX - 500` for exact success, then to
`U256::MAX - 499` and `U256::MAX - 253` for the two revert cases.

### Replaying mixed recipients

With the same pinned sei-load checkout in `SEI_LOAD` and the standard
signed fixtures already in `LOADS`, generate the additional schedules
with the newer checkout. Use `ba9e675` as `OLD` and `3e0ffd5` as `NEW`.

```sh
lab=crates/axion-giga/examples/frontier
python3 -B "$lab/token_mix.py" "$SEI_LOAD" "$LOADS"
python3 -B "$lab/blend.py" "$LOADS" "$LOADS"
python3 -B "$lab/blend.py" "$LOADS" "$LOADS/holdout" --holdout
ln -s holdout/blend-erc20 "$LOADS/multi-held"
```

The two blends vary the shared fraction across roads. The generator
also produces single-recipient shares of 25%, 85% and 80% in
`multi-quarter`, `multi-burst` and `multi-late`. The placement applies
to the signed input. Canonical ordering can change which calls execute
first. A separate unit test fixes the VM order to test the discovery
limit. The balanced fixtures split 500 calls as evenly as possible
across two, eight or sixteen recipients. The skewed fixtures start
with sixteen and redirect all but the first two or eight to the first
recipient.

Run the staged comparison in both orders. `multi-held` gives the
second blend a distinct name in the output.

```sh
set -eu
out=$(mktemp -d)
export RAYON_NUM_THREADS=8 FOLLOW_PLAN=1
unset CHECK_OUTPUT RECOVERY_ONLY
cases="blend-erc20 multi-held multi-quarter multi-burst multi-late multi-2 multi-8 multi-16 skew-2 skew-8"
forward=""
reverse=""
for name in $cases; do
    forward="${forward:+$forward,}$LOADS/$name"
    reverse="$LOADS/$name${reverse:+,$reverse}"
done
python3 -B "$lab/stages.py" "$OLD" "$NEW" "$forward" 20000 500 8 1 1 > "$out/forward.csv"
python3 -B "$lab/stages.py" "$NEW" "$OLD" "$reverse" 20000 500 8 1 1 > "$out/reverse.csv"
```

Repeat the two staged commands with `cases` set to
`erc20-shared partial-shared erc20-disjoint partial-disjoint erc20-transfer`
and rebuild both lists for the controls. Use a fresh output directory.

For the paired follower use the same local sender-cache harness
described above. Set `PASSES=2` in each direction and keep
`PROFILES=0,100`. Run `blend-erc20`, `multi-held`, `multi-2`,
`multi-8`, `multi-16` and `skew-8`, then reverse both the fixture
and binary order. Repeat the two runs with fresh processes.
