# Following signed roads

## What the node can measure

A node can reuse a classical sender if it already verified that transaction locally.
An explicit RPC forward or a submission routed to another owner qualifies only
when the remote success response names the same hash. The cached sender
comes from local decoding. SIP-5 authorization is separate.

The forwarding cache holds at most 65,536 entries across 16 shards. A new
insertion also retires old entries in its shard after 4,096 roads of local
progress. Local admissions have their own capacity and take precedence.
Only local admissions count for the RPC's already-known check. Both caches
consume a hit once. Exact copies of a small classical envelope in one
block can share that hit. Delayed acknowledgements, evictions, repeats
across blocks and traffic first seen on another node can reduce reuse.

Use rates over the same busy interval on the same node. For example, the
fraction of classical recovery opportunities served from either cache is

```promql
sum by (instance) (
  rate({__name__=~"axion_(admitted|forwarded)_senders_total",outcome="taken"}[5m])
)
/
(
  sum by (instance) (
    rate({__name__=~"axion_(admitted|forwarded)_senders_total",outcome="taken"}[5m])
  )
  + sum by (instance) (rate(axion_recoveries_total{path="follow"}[5m]))
)
```

Use just `axion_forwarded_senders_total{outcome="taken"}` in the numerator
for the forwarding contribution. A `dropped` entry is an eviction. The
denominator counts cache takes and follow-path recovery attempts, including
failed recoveries. It excludes transactions rejected before recovery and
SIP-5 transactions. A zero denominator means there was no sample.

The follow loop checks the queue twice. First it polls for a successor to
plan while sealing. If none is ready, it seals and applies the current road
anyway. Only an empty queue after this work and the AppQC gate can stall
the next iteration.

```promql
sum by (instance, outcome) (rate(axion_road_lookahead_total[5m]))
sum by (instance) (rate(axion_road_input_waits_total[5m]))
sum by (instance, phase) (rate(axion_road_input_wait_seconds_total[5m]))
```

Run the three queries separately. For lookahead availability use
`ready / (ready + empty)`. Inspect errors and disconnects separately.
The wait counters exclude the first receive per connection and failed
receives. The time series give seconds waited per second. The split is
at the return from the follower's fetch. Time before that point includes
waiting for a road to exist. Time after fetch includes queueing, read-ahead,
decoding and scheduling, so it only bounds the wait attributable to decoding.
Time with a full decoded queue is already visible as
`axion_stage_wait_seconds_total{stage="decode",on="room"}`.

## Reproduce the controlled replay

Generate the signed CLOBv1 fixtures using the [frontier instructions](../../axion-giga/examples/frontier/README.md)
and its `flow.py`, `holdout.py` and `tail_flow.py` scripts. Run from the
repository root. Run the test alone since it takes deltas of process counters.

```sh
export AXION_FOLLOW_BENCH="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
export RAYON_NUM_THREADS=8 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
export ENGINE=51 ROAD=500 PASSES=4 PROFILES=inline,0,50,100
nice -n 19 cargo test --release --locked -p axion-pipeline --lib \
    --features pq,exact-repair bench::overlap::signed_overlap -- \
    --exact --ignored --test-threads=1 --nocapture > overlap.log
python3 crates/axion-pipeline/bench/overlap.py overlap.log
```

Use `ENGINE=1` for stock BlockSTM. The feature makes mode 51 available
to the benchmark. It does not select a different node engine.
For a constrained decoder, repeat with `AXION_RECOVER_THREADS=1`,
`PROFILES=0,100` and `PASSES=2`.

The inline control decodes the successor synchronously before sealing.
The numeric profiles use a bounded queue of four decoded roads and
prepopulate the stated percentage of locally verified senders outside
the timer. The test requires distinct classical transactions that fit the
cache, checks the exact counts of takes and recoveries, and rotates profile
order across passes. Each road must match sequential execution on the tip,
gas used, application hash, state hash, BUD hash and receipt hash.

The timed region starts with the first decode and includes the last apply
and handoff. The replay uses the follower's recovery and sealing pools,
execution, state application and settlement. It supplies already fetched
roads through a synchronous channel. It omits network and consensus delays,
Tokio dispatch, state read-ahead, RPC verification cost, AppQC waits and
durable storage. Cache coverage is a controlled input here.

`ready` counts successors available before sealing. `stalls` counts
second polls that still found an empty queue. `first_s` is startup,
`empty_s` is subsequent input wait and `full_s` measures producer backpressure.
Plan and seal timings overlap each other and decoding. `wait_seal_s`
measures how much later sealing finished than planning when paired,
and `wait_plan_s` measures the reverse. Avoid summing concurrent intervals.
`speed_vs_cold` divides total cold wall time by the profile's total wall time.
The last three columns summarise that ratio for individual passes, each
pooled across the same fixtures.

### CPU time across worker pools

On Linux, set `AXION_FOLLOW_CPU_TIME=1` to measure the process CPU
time consumed by all threads during each replay. The clock brackets
the wall timer inside `replay`, after cloning the input. It excludes
genesis, filling the sender cache, building the sequential reference
and waiting for the driver's start signal. Run the test alone.

Each `cpu_time` row records the fixture, engine, pass, profile and
process CPU nanoseconds. Both Python reports show seconds as `cpu_s`.
Divide CPU seconds by wall seconds to estimate average cores in use,
or divide by input count for CPU cost per input. The CPU clock can
exceed wall time and includes concurrent work such as deferred drops.
It cannot attribute that work to individual pools.

Enable the timer on both sides of `paired.py`. The two drivers reject
partial timing data. Existing logs without this timer keep their
original output columns.

Pass `--samples` to `paired.py` to save `samples.csv` in the new log
directory after validation. Each row contains both builds' measurements
for one fixture, engine mode, pass and cache profile. The `first` column
identifies which build ran first. Times ending in `_ns` are nanoseconds.
The usual summary on stdout still pools fixtures by pass. Its time
changes use candidate divided by baseline. To measure a throughput
change on equal inputs, divide baseline wall time by candidate wall
time and subtract one.

### Time inside the engine

Set `AXION_FOLLOW_BULK=1` on both builds to start the global Rayon pool
at the same bulk priority as `axion-follow`. Run the test alone in a
fresh process. Recovery and sealing workers already request this
priority. Without the flag, execution inherits the test runner's
priority, which can leave the other pools waiting for CPU under load
on Linux. Keep these two settings separate when comparing timings.

Set `AXION_FOLLOW_ENGINE_TIME=1` on both builds to time the configured
engine inside each plan. The wrapper lives only in the replay test.
It times the whole engine invocation, including scheduling, VM calls,
validation, repair and the final change set. Each raw log gains one
`engine_time` row per fixture, mode, pass and profile, with the number
of invocations and their total elapsed nanoseconds.

`paired.py` checks for one invocation per road and matching timing
coverage in both builds. It reports `engine_calls`, `engine_s` and
`plan_minus_engine_s`. The latter includes the rest of planning, such
as processing outcomes and staging state. The two intervals partition
`plan_s`. Both can overlap sealing. With timing disabled the original
log and CSV columns are unchanged.

```sh
export AXION_FOLLOW_ENGINE_TIME=1 ENGINE=1 PROFILES=100 PASSES=6
python3 -B crates/axion-pipeline/bench/paired.py "$OLD" "$NEW" "$out/timed"
```

Use the signed fixture paths, pool sizes and road size above. Here
`OLD` and `NEW` are the two pipeline test executables and the output
directory must be new.

### Comparing sequential results across builds

Set `AXION_FOLLOW_ORACLE=1` for `paired.py` with two binaries built
with this version of `overlap.rs`. Each binary prints its sequential
reference once per fixture road before timing. The driver requires
identical gas used and identical application, legacy, state, bud and
receipt hashes across the binaries. It rejects missing, duplicate,
malformed or unexpected references before reporting timings. This
supplements the existing checks within each binary. Leave it unset
when replaying old binaries without this output.

## Measurements on the research branch

This offline run used nine available logical CPUs and eight threads each
for execution, recovery and sealing. The mixed sample contains 16,000
holdout, 20,000 Zipf and 20,000 tail calls per pass, in roads of 500.
Four passes through each profile give 224,000 transactions per row.
Seconds below are totals over those passes. An inline run has no queue.

| Mode 51 profile | Cached | Recovered | Ready / eligible | Input stalls | Decode s | Wall s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Inline | 0 | 224,000 | n/a | n/a | 4.46 | 17.91 |
| Cold | 0 | 224,000 | 436 / 436 | 0 | 8.24 | 21.77 |
| Half | 112,000 | 112,000 | 436 / 436 | 0 | 5.96 | 19.41 |
| Full | 224,000 | 0 | 436 / 436 | 0 | 1.93 | 13.20 |

With one recovery thread and two passes, the cold run missed 60 of 218
lookaheads. Sixteen misses were hidden by the time the loop checked again.
The other 44 cost 461 ms in total. Full reuse restored 218 of 218 ready
successors. The steady-state queue can hide the delay without eliminating
CPU cost. The first road still requires decoding in every profile.

In the eight-thread cold run, planning (including execution and staging)
took 19.51 s, sealing 6.15 s and state application 1.75 s. Across paired
roads the sealer finished 12.57 s earlier in aggregate when it led, and
26 ms later when it trailed. Even with full reuse, planning took 11.48 s
of 13.20 s wall time. This points to execution and staging as the largest
remaining costs for this mix.

Wall times were noisy on this host. A preliminary run with the previous
pending index had cold overlap ahead of inline (20.15 s vs 24.52 s).
The ordering reversed above. Both runs achieved 436 of 436 cold lookaheads.
There is no stable speedup estimate for overlap or a measured live hit rate
in these data.

A two-pass stock BlockSTM control (20,000 transfers and 20,000 disjoint
ERC-20 calls per pass) also had 156 of 156 successors ready and zero
input stalls, both cold and with full reuse.

The earlier, separate [isolated stage comparison](../../axion-giga/examples/frontier/README.md#signed-replays-with-eight-workers-and-500-transactions-per-road)
helps interpret the planning interval. In the mixed candidate run, 10.41 s
of 18.63 s were inside the engine, 2.31 s preceded it and 5.91 s followed
it. The last interval includes receipts and fees as well as state staging.
Those shares describe the isolated run, where the previous road was
already committed.

### Pending-state comparison

Planning against an uncommitted parent used to allocate and copy every
physical key into another map. The compact index retains one candidate
row per hash. It checks the full key and uses exact binary search on a
collision, preserving the distinction between a deletion and an unchanged
row. The index can be freed inline at apply.

In an isolated check with 8,192 distinct 53-byte keys, building the index,
probing every key and an equal number of absent keys in shuffled order,
and dropping it took a median 1.77 ms before and 0.56 ms after. Probes alone
rose from 0.37 to 0.42 ms. Each method ran 40 measured times in alternating
order after four warmups. This measures the index in isolation, excluding
row construction and state application.

For a separate whole-loop comparison we ran the cold profile on the three
mixed inputs, reversing build order on alternate passes. Use `PROFILES=0`
and `PASSES=1` for each process. For the reference build restore just
`crates/axion-flat-state/src/view.rs` from the parent of the index change
in a separate worktree. The reference binary in this comparison predates the queue
position fix and the extra stage readings. The cold
profile inserts no senders and the extra counter reads are outside the
timer.

| Mixed pass | First build | Previous index s | Compact index s |
| --- | --- | ---: | ---: |
| 1 | Previous | 5.806 | 5.273 |
| 2 | Compact | 6.301 | 5.363 |
| 3 | Previous | 6.163 | 5.687 |
| 4 | Compact | 6.071 | 6.596 |
| Total | | 24.340 | 22.920 |

The compact index saved 5.8% wall time in aggregate over 224,000
transactions per build. Both builds had every successor ready. Three
of the four comparisons favoured the compact index. The fourth went
the other way, so this is a workload-specific estimate.

### Recovery pool size

A separate cold run varied only the recovery pool size and the order of
the queued and inline profiles. Each row covers two passes of the same
56,000 transactions per profile. Run `PASSES=1` with `PROFILES=0,inline`
and `AXION_RECOVER_THREADS` set to 2, 4 and 8 in turn, then use
`PROFILES=inline,0` in reverse worker order. Pass the two log paths for
each worker count to `overlap.py` together.

| Workers | Ready / eligible | Stalls | Wait ms | Queued s | Inline s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 215 / 218 | 1 | 3.0 | 8.82 | 11.04 |
| 4 | 218 / 218 | 0 | 0.0 | 9.94 | 12.62 |
| 8 | 218 / 218 | 0 | 0.0 | 11.20 | 12.75 |

The two-worker queue was fastest in both orders. With eight workers the
producer waited 5.34 s for queue space, up from 1.23 s with two. Planning
took 9.90 s with eight and 7.58 s with two. This pattern is consistent
with competition for CPU. Even the inline controls varied substantially.
These measurements leave the production worker defaults and queue depth
unchanged. Repeat under node load before choosing a smaller pool.

## Sealing while the successor executes

Only the cursor needs the legacy digest. The hash-only sealer now hashes the
other BUD leaves while computing that digest, then inserts the cursor hash at
its physical key position. Each chunk reuses a payload buffer. The proof
path still retains the complete tree. The lattice calculation batches 32
changes per accumulator and frames ordinary rows on the stack. The admission
view skips unrelated storage by searching the sorted pending rows for each
relevant prefix. The successor still reads the same immutable pending view.

### Isolated check against `6d606ea`

The two builds alternated at each road with the previous road already
committed. Receipt counts, gas and all five hashes matched on 768 paired
roads. Totals in seconds include 224,000 signed calls per build on the
mixed fixtures and 160,000 transactions per build for the transfer controls.

| Workload | Roads | Old seal | New seal | Faster seals | Old seal + apply | New seal + apply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mixed, mode 51 | 448 | 0.791 | 0.725 | 251 | 1.348 | 1.229 |
| Transfers, BlockSTM | 320 | 0.218 | 0.214 | 144 | 0.388 | 0.372 |

Mixed sealing time fell 8.3% in aggregate and improved in each of four
passes. Transfer sealing fell 2.1% in aggregate, though the median road
was slower. Even the unchanged execution engine varied by 7% to 8% in total
time between builds. The follower measurements below include contention
between the pools and show how much of a seal is visible to the caller.

### Concurrent follower replay

The same nine logical CPUs ran eight threads each for execution, recovery
and sealing. Both builds used mimalloc. We ran each suite twice, reversing
fixture order the second time. Each mixed row covers 16 paired passes of
56,000 transactions per build. Each BlockSTM row covers eight paired
passes of 80,000 transactions per build. Cold means no cached senders.
Full means the cache holds every sender before the timer starts.

| Replay | Old seal s | New seal s | Old wall s | New wall s | Wall change | Faster passes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mixed / cold | 10.991 | 10.204 | 27.842 | 26.685 | -4.2% | 10 / 16 |
| Mixed / full | 5.265 | 4.183 | 19.571 | 18.854 | -3.7% | 10 / 16 |
| Transfers / cold | 4.871 | 4.548 | 11.629 | 11.788 | +1.4% | 5 / 8 |
| Transfers / full | 1.271 | 1.070 | 6.448 | 6.794 | +5.4% | 3 / 8 |

Mixed sealing time fell 7.2% cold (13 of 16 passes) and 20.5% with full
reuse (15 of 16). Dropping any one paired pass left the wall time saving
between 2.4% and 6.4% cold and between 0.8% and 5.7% with reuse. Both
builds had all 1,744 successors ready cold and missed one with full reuse.

For a paired road, let P and S be the times when planning and sealing
finish, measured from a common start. If planning is unchanged, making
sealing instantaneous can save at most `max(0, S - P)` at that join. A
reduction in CPU contention could also change P.

The cold follower spent 23.98 of its 26.69 seconds planning. Across
overlapping roads the old sealer finished later than planning by a total
of 26.6 ms. The new one trailed by 7.4 ms. With full reuse these
totals were 5.6 ms and 1.6 ms. This measures the excess on paired roads,
excluding the final unpaired seal. It explains little of the wall time
difference. Planning and decoding also varied, so these runs cannot
isolate the contribution of lower CPU contention.

The transfer controls were slower overall. With full reuse the native
fixture alone went from 1.084 s to 1.471 s, losing all eight comparisons.
The three ERC-20 fixtures together saved 41 ms. Replaying only native
transfers with full reuse for 32 passes in each binary launch order gave
6.744 s versus 7.239 s overall (+7.3%). The candidate won 33 of 64
individual passes. The median paired wall time ratio was 0.996.

We also tried restoring the old parallel threshold of 1,024 BUD leaves
including the cursor. In a direct comparison on that same native fixture
it took 9.044 s against 8.426 s when splitting at 256 pending rows.
Two copies of the baseline differed by 3.0% in wall time over 32 passes.
These estimates depend on host load. We kept the threshold at 256
rows and left the node engine and pool defaults unchanged.

A separate pilot built the pending lookup index in the background. That
build lost all four cold process pairs on the mixed workload, taking 18.5%
longer than the baseline. The index remains synchronous.

### Reproduce the comparison

Follow the [isolated stage instructions](../../axion-flat-state/README.md#reproduce)
with `base=6d606ea014209e206b80716eca7bec3b50ba6da5`, using
`nice -n 19` for both runs of `stages.py`. Keep that cross-build check.
Each follower also checks every road against serial execution in its build.

For follower timings use two disposable checkouts. Copy this revision's
`crates/axion-pipeline/src/bench/overlap.rs` to the baseline before building
so both test binaries support the same barrier. Apply the test-only
mimalloc changes in the linked instructions to both checkouts. In each
checkout build the test binary with the same package and feature set.

```sh
cargo test --release --locked --lib -p axion-pipeline -p axion-giga \
    -p axion-flat-state -p axion-executor --features pq,exact-repair --no-run
```

Set `OLD` and `NEW` to the respective `axion_pipeline` test executables
printed by Cargo. Use a fresh output directory for each invocation.

```sh
export RAYON_NUM_THREADS=8 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
export PROFILES=0,100 ROAD=500
driver=crates/axion-pipeline/bench/paired.py
export AXION_FOLLOW_BENCH="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
ENGINE=51 PASSES=8 nice -n 19 python3 -B "$driver" "$OLD" "$NEW" target/pairs-mixed
export AXION_FOLLOW_BENCH="$LOADS/transfer,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/erc20-transfer"
ENGINE=1 PASSES=4 nice -n 19 python3 -B "$driver" "$OLD" "$NEW" target/pairs-stock
```

Repeat with both fixture lists in reverse order and fresh output paths.
For the mixed repeat use `PROFILES=100,0`. Keep `PROFILES=0,100` for
the transfer repeat. This flips the initial build for every fixture and
profile in both suites. Sum the two runs' times before computing changes.

The driver runs a complete fixture on one build while the other waits.
It rotates the first build by pass, fixture and cache profile. Each paired
pass pools the same fixtures, with no samples removed. The last two columns
show the extremes obtained by leaving out one paired pass at a time. These
are sensitivity checks. The output directory retains both raw logs.

For the native diagnostic set `AXION_FOLLOW_BENCH="$LOADS/transfer"`,
`ENGINE=1 PROFILES=100 PASSES=32`. Run twice with fresh directories,
swapping the binary arguments for the second run. Restore the build labels
before pooling. The threshold control changes only the serial condition in
`PendingLeaves::hash` to `rows.len() + 1 < 1024`.

## Independent native transfers

This section describes the first version in `a11f3d4`. The
[shared recipient extension](#shared-native-recipients) below relaxes
the restriction on repeated recipients.

The original `transfer` fixture moves zero wei. Each transaction pays the
fee and increments a nonce without crediting its recipient. The
[new fixtures](../../axion-giga/examples/frontier/README.md#reproduction)
keep the same sender and recipient pairs and move one wei. All three
fixtures consume 21,000 gas per successful transaction.

### When the payments can run together

On revm, every sender and recipient must be distinct across the entire
road. Workers execute the original VM on the same immutable parent.
Every execution must succeed. Each transaction can access its own
endpoints, check that the registry is unwritten and credit the collector.
The path excludes calls to code, native contracts, storage changes,
account deletion and reads of the fee collector.

In transaction order, no earlier payment changes either endpoint of the
next payment or the registry. Each worker therefore saw the same inputs
as in sequential execution. The merge checks each declared gas limit
against the remaining block budget before deducting actual use. Nobody
observes intermediate fee credits, so the merge can add the nonnegative
fees once with checked arithmetic. The engine publishes no changes until
the full road qualifies. A failed eligibility check returns the original
road to ordinary execution. Fatal VM or state errors during execution
still propagate.

The ordinary scheduler discounts 21,000 intrinsic gas per transaction.
A batch of 21,000-gas transfers therefore could never clear the default
four-million-gas threshold. Independent payments avoid the shared write
log and its validation pass, so their threshold now counts the full
declared gas. With multiple workers and the default settings, 190 tight
payments stay sequential and 191 qualify for the independence check.
Shared endpoints and rejected payments retain the old scheduling rule.

To check the cutoff, we temporarily set `min_gas` to zero in the paired
benchmark and compared against sequential execution on `transfer-tight`.
With eight workers, parallel execution won 83/400 engine comparisons at
100 transactions, 128/200 at 200, 120/160 at 250, 134/160 at 500 and
37/40 at 1,000. This suggests a crossover between 100 and 200 under
these conditions. It will depend on hardware and load.

### Isolated engine results

We alternated binaries after each road, measuring the engine separately
from decoding, planning outside the engine, sealing and applying changes.
The wall interval in this test includes those stages without pipelining.
Each row covers four passes of 40 roads. Percentages use the median
paired change in elapsed time.

| Fixture | Engine | Engine wins | Whole road | Whole road wins |
| --- | ---: | ---: | ---: | ---: |
| `transfer` | +4.2% | 73/160 | −0.5% | 84/160 |
| `transfer-one` | −16.4% | 115/160 | −3.0% | 90/160 |
| `transfer-tight` | −42.4% | 140/160 | −8.4% | 110/160 |

The clearest engine gain is for one-wei transfers that previously ran
sequentially. The zero-value control had no consistent isolated gain.
Concurrent follower wall times include contention with recovery and
sealing. They cannot isolate the engine effect.

The two builds agreed on gas, receipt counts and five hashes on all
480 paired native roads, 240 ERC-20 roads and 224 mixed roads. Each
build also checked its block outputs against sequential execution.
A further pass compared individual outcomes on all 60,000 signed native
transactions. The control workloads showed variation in both directions.
For example, the median wall time for disjoint ERC-20 transfers rose
2.1% even though token calldata excludes this optimisation.

### Follower results against `daee46c`

Each pair replays the same 20,000 signed transactions in roads of 500.
A cached sender was recovered before the clock started. On a cold replay
all signatures require recovery. Each of the execution, recovery and sealing
pools has eight workers. We report the median of the percentage changes
in wall time for individual pairs. A negative change means less time.
The time columns sum all passes.

| Payment | Gas limit | Sender cache | Baseline (s) | New (s) | Median change | New faster |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| 0 wei | 200,000 | Full | 7.342 | 4.920 | −23.8% | 16/24 |
| 1 wei | 200,000 | Full | 8.434 | 7.767 | −12.2% | 15/24 |
| 1 wei | 21,000 | Full | 16.045 | 11.695 | +3.3% | 11/24 |
| 0 wei | 200,000 | Cold | 8.611 | 7.676 | −5.1% | 11/16 |
| 1 wei | 200,000 | Cold | 7.324 | 6.663 | −2.5% | 9/16 |
| 1 wei | 21,000 | Cold | 6.355 | 6.647 | −6.5% | 9/16 |

On the 200,000-gas payments with full reuse, both launch orders favoured
the new engine on median wall time. The magnitude varied across builds.
For example, before the change to count intrinsic gas, the median gains
with full reuse were just 1.2% for zero wei and 3.9% for one wei.
Both versions already ran these fixtures on the independent path.

The 21,000-gas result is particularly sensitive to host load. A single
cached baseline pass took 7.823 s. Dropping that pair would change the
aggregate from 27.1% less time to 29.6% more. All samples are retained.

We repeated only the cached 21,000-gas case, with 32 passes in each
launch order. Across those 64 pairs, wall time fell from 12.366 s to
9.613 s. The median change was −20.2% with 52 wins. Including the
original 24, the median change across all 88 pairs was −16.9% with
63 wins. Cold results are weaker. The new build won nine of 16 tight
pairs but took 4.6% longer in total.

### Original zero-value regression

We compared the latest build directly with `6d606ea`, before the sealing
changes. Across 64 cached pairs on `transfer`, the new build won 37 times.
Total wall time fell from 8.985 s to 8.532 s (−5.0%). The median change
was −3.3%. Total sealing time fell from 1.997 s to 1.616 s, while time
waiting for sealing rose from 21 ms to 42 ms. The earlier 7.3% aggregate
slowdown did not recur. Given the variation across runs, the evidence for
a speedup on zero-value calls is weaker than for one-wei payments.

### Reproduction

Generate the signed fixtures using the updated script. Follow the
[isolated stage instructions](../../axion-flat-state/README.md#reproduce)
with `base=daee46c9897022cb3b91cea80a506b4cc4f265b6`. Use the same
two mimalloc follower builds as in [the sealing comparison](#reproduce-the-comparison).
Both versions already support the replay barrier.

```sh
export ENGINE=1 ROAD=500 RAYON_NUM_THREADS=8
export AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
driver=crates/axion-pipeline/bench/paired.py
native="$LOADS/transfer,$LOADS/transfer-one,$LOADS/transfer-tight"
reverse="$LOADS/transfer-tight,$LOADS/transfer-one,$LOADS/transfer"
unset CHECK_OUTPUT RECOVERY_ONLY
nice -n 19 python3 -B "$lab/stages.py" "$ref/$bin" "$bin" "$native" 20000 500 8 4 1 > target/native.csv
CHECK_OUTPUT=1 nice -n 19 python3 -B "$lab/stages.py" "$ref/$bin" "$bin" "$native" 20000 500 8 1 1 > target/outcomes.csv
python3 -B "$lab/stages_report.py" target/native.csv
export AXION_FOLLOW_BENCH="$native"
PROFILES=100 PASSES=12 nice -n 19 python3 -B "$driver" "$OLD" "$NEW" target/warm
export AXION_FOLLOW_BENCH="$reverse"
PROFILES=100 PASSES=12 nice -n 19 python3 -B "$driver" "$NEW" "$OLD" target/warmswap
export AXION_FOLLOW_BENCH="$native"
PROFILES=0 PASSES=8 nice -n 19 python3 -B "$driver" "$OLD" "$NEW" target/cold
export AXION_FOLLOW_BENCH="$reverse"
PROFILES=0 PASSES=8 nice -n 19 python3 -B "$driver" "$NEW" "$OLD" target/coldswap
```

Restore the build labels in the two swapped runs. Group the raw
`overlap` records by fixture, cache profile and pass in each run, using
`overlap.read_log`. Keep all passes, including startup and outliers.
Use `stages_report.read_pairs` for the individual engine measurements.
The summary script prints speed ratios in the opposite direction.

```sh
PYTHONPATH=crates/axion-pipeline/bench python3 -B - <<'PY'
from collections import defaultdict
from pathlib import Path
from statistics import median
from overlap import read_log

pairs = defaultdict(list)
for tag in ("warm", "warmswap", "cold", "coldswap"):
    a, b = [read_log(Path("target", tag, arm + ".log")) for arm in ("base", "candidate")]
    if tag.endswith("swap"):
        a, b = b, a
    for profile, rows in a.items():
        assert rows.keys() == b[profile].keys()
        for key, row in rows.items():
            pairs[key[0], profile].append((row["wall"], b[profile][key]["wall"]))
for key, data in pairs.items():
    seconds = [round(sum(column) / 1e9, 3) for column in zip(*data)]
    change = 100 * (median(y / x for x, y in data) - 1)
    print(key, seconds, round(change, 1), sum(y < x for x, y in data), len(data))
PY
```

For the 64 extra cached pairs, repeat both warm commands with
`AXION_FOLLOW_BENCH="$LOADS/transfer-tight"`, 32 passes each and fresh
output paths. Repeat with `transfer` and the earlier `6d606ea` baseline
built with the same barrier to check the original sealing regression.

For the batch size experiment, start with `0772066`. The pilot used
`account` in place of `account_without_code` for the final collector read
in both arms. The fixture collector has no code. In one copy,
replace `stm: BlockStm::default()` in
`frontier/paired.rs` with `stm: BlockStm { min_gas: 0, ..BlockStm::default() }`.
Compare the two frontier binaries with `stages.py`, arm 1, on
`transfer-tight`. Use four passes at 500 transactions and two at the
other sizes.

## Shared native recipients

For later changes to account reuse and the contention fallback, see the
[Block-STM measurements](../../axion-blockstm/README.md).

A recipient can now receive several credits in the same road. No sender
can pay twice or receive a credit. All the previous checks on calldata,
code, native contracts, fees and gas remain in force.

A successful plain transfer can change its recipient's balance but cannot
execute code that observes it. Under the gas rules in `axion_engine::cfg`,
the intrinsic charge and transfer log are independent of whether the
recipient already has a balance. Each worker verifies the original nonce
and the exact credit against the parent. The merge takes the first
absolute recipient write, then adds only subsequent payment amounts.
Zero-value calls contribute no credit. If the running sum overflows,
the ordinary engine determines the outcome in order. A recipient who
spends anywhere in the road would invalidate this argument.

### Measurements against `a11f3d4`

All fixtures contain 20,000 distinct senders paying one wei each.
We used eight workers in each pool and roads of 500 payments. Values are
median paired changes in elapsed time. The engine and whole-road columns
use 160 paired roads per fixture. Each follower pair covers all 20,000
transactions, with 20 pairs per fixture for full reuse and 12 cold.

| Recipients | Gas limit | Engine | Whole road | Cached follower | Cold follower |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 21,000 | −31.7% | −6.5% | −6.5% | −8.4% |
| 16 | 21,000 | −31.0% | −5.1% | −7.0% | −4.6% |
| 1 | 200,000 | −51.4% | −11.7% | −16.2% | −16.9% |

The new engine was faster in 430 of 480 pairs. All agreed on gas,
receipt counts and five hashes. The extra outcome check matched sequential
execution on all 60,000 inputs. On 240 paired roads of the original
three native fixtures, median engine time fell 1.0% and whole-road time
rose 1.7%. The zero-value control alone took 12.5% longer in the engine
in this run. These local runs are sensitive to host load.

To reproduce, use the commands above with `base=a11f3d45e6f77c6542c7e728075844b5d48f2b18`.
Set `native="$LOADS/transfer-hub,$LOADS/transfer-fan,$LOADS/transfer-hub-wide"`
and reverse that list for `reverse`. Use ten passes per warm command and
six per cold command, with fresh output directories. Keep the four
paired passes and the separate outcome check for the stage comparison.

## Signed ERC-20 decoding and ordering

The comparison starts at `39fcf3b`. Commit `48c458f` adds the same
measurement code to that executor. The candidate is `7210876`. Both
use Block-STM, eight workers per pool and roads of 500 signed inputs
on a shared nine-CPU host.

An exact repeat of a small classical envelope needs just one decode and
at most one sender recovery in its block. Equality covers every signed
byte. SIP-5 and envelopes over 4096 bytes keep the ordinary decode path.
A malformed repeat keeps its own drop index. Every valid occurrence
still goes to ordering. Cache takes and recovery attempts therefore
measure work done, which can be less than the number of submitted inputs.

When all fee-eligible candidates have the same nonce, accepting one
cannot unlock a successor. Sorting indices once by tip, hash and original
position gives both the conflict resolution order and the final order.
Only accepted bids reserve their senders. Mixed nonces keep the two sorts.

### Repeating signed inputs within a road

On each road keep the first `500 - floor(500 * percent / 100)` inputs,
then fill the tail by cycling through that prefix. This is a synthetic
repeat rate. It says nothing about the frequency of duplicates on a live
network. Compare the builds **within** a row. At higher repeat rates
both builds execute fewer transfers.

Each change is the median of candidate time divided by baseline time
minus one. Whole-road time covers decode through apply without overlap.
The sender cache is empty. The plan column includes ordering and the VM.

| Repeat share | Recoveries per road, old to new | Pairs | Decode | Plan | Whole road | Faster roads |
|---:|---:|---:|---:|---:|---:|---:|
| 0% | 500 to 500 | 320 | +1.6% | −11.9% | −2.4% | 180 |
| 1% | 500 to 495 | 160 | +3.4% | −9.2% | +0.9% | 77 |
| 5% | 500 to 475 | 160 | −1.9% | −7.9% | −2.4% | 99 |
| 10% | 500 to 450 | 320 | −6.2% | −9.4% | −6.6% | 226 |
| 25% | 500 to 375 | 320 | −19.0% | −8.5% | −13.0% | 259 |
| 50% | 500 to 250 | 160 | −40.4% | −11.8% | −27.0% | 149 |
| 90% | 500 to 50 | 160 | −58.4% | −13.0% | −46.1% | 154 |

The equality scan costs time on distinct inputs. At 1% repeats the
savings were too small to cover the extra work in this run. At 5%
median decode time fell slightly but summed decode time rose 1.3%.
The 10% and 25% rows improved in both launch orders.

### Distinct inputs with overlapping execution

Each [paired follower measurement](erc20-decode-wall.csv) covers
20,000 distinct calls from one of six schedules, for 1.92 million
calls per build. Throughput divides the baseline time by the candidate
time within each pair. The pooled column uses the sums of elapsed times.

| Sender cache | Old seconds | New seconds | Median throughput change | Pooled change | Wins |
|---|---:|---:|---:|---:|---:|
| Empty | 13.505 | 13.037 | +2.1% | +3.6% | 28/48 |
| Full | 6.360 | 6.003 | +6.6% | +5.9% | 34/48 |
| Both | 19.866 | 19.041 | +4.1% | +4.3% | 62/96 |

With full cache coverage, time in planning outside the engine fell
14.7% at the paired median and improved in 41 of 48 pairs. Decode
time rose 7.7%. Engine time changed by +0.2%. The stages overlap.
Median full-cache throughput improved by 7.4% in the first set and
6.6% in the second, though the second set's pooled gain was only 1.8%.
The smaller cold gain was less consistent across individual pairs.
These are local replays with controlled cache contents. They exclude
networking, consensus and durable storage.

The follower replay excludes disk read-ahead. A separate counting
test verifies that 500 distinct senders calling one contract issue
1,002 account and code prefetches instead of 2,000. Only the first
destination is shared across the road. Other destinations are still
prefetched, and execution always performs its own state reads.

### Reproduce the comparisons

Use the [mixed signed fixtures](../../axion-blockstm/README.md#replaying-mixed-recipients)
and the two frontier binaries built at `48c458f` and `7210876`. The
following commands take absolute executable paths in `OLD` and `NEW`.
Each wrapper asserts the recovery count per road. The processes also
log totals to standard error. The CSV column `n` counts receipts.

```sh
set -eu
out=$(mktemp -d)
lab=crates/axion-giga/examples/frontier
export OLD NEW RAYON_NUM_THREADS=8 FOLLOW_PLAN=1
unset CHECK_OUTPUT RECOVERY_ONLY
printf '%s\n' '#!/bin/sh' 'EXPECT_RECOVERIES=raw exec "$OLD" "$@"' > "$out/base"
printf '%s\n' '#!/bin/sh' 'EXPECT_RECOVERIES=unique exec "$NEW" "$@"' > "$out/latest"
chmod +x "$out/base" "$out/latest"
for series in main low; do
    case "$series" in
        main) up="0 10 25 50 90" down="90 50 25 10 0" ;;
        low)  up="0 1 5 10 25" down="25 10 5 1 0" ;;
    esac
    for p in $up; do
        REPEAT_PERCENT=$p python3 -B "$lab/stages.py" "$out/base" "$out/latest" \
            "$LOADS/blend-erc20,$LOADS/multi-8" 20000 500 8 1 1 > "$out/$series-$p-fwd.csv"
    done
    for p in $down; do
        REPEAT_PERCENT=$p python3 -B "$lab/stages.py" "$out/latest" "$out/base" \
            "$LOADS/multi-8,$LOADS/blend-erc20" 20000 500 8 1 1 > "$out/$series-$p-rev.csv"
    done
done
```

Reverse the build labels in the reverse CSVs. Pair by series, direction,
fixture, pass, arm and road. For the extra outcome checks set
`CHECK_OUTPUT=1` on separate invocations. The two repeat fixtures were
checked at 25% and 90%, plus `transfer-one` at 25%. The distinct controls
used the six follower fixtures, `transfer`, `transfer-one`, `erc20-disjoint`,
`erc20-shared`, `erc20-transfer`, `partial-disjoint`, `clob-shared` and
`flow-zipf`, with both repeat variables unset. Across these 380,000
inputs the checked outcomes matched sequential execution. The builds
also agreed on gas, counts and five hashes.

Follow the same mixed-recipient instructions for the follower with
`PASSES=2` and `PROFILES=0,100`. Reverse fixture and binary order together.
For the second set start with the reversed fixture list and the original
binary order and use `PROFILES=100,0`, then reverse both again.

## Materialising decoded transactions and ordering metadata

This round compares `ad50b74` with `8758c6f` on the same nine logical
CPUs. Both builds already share sender recovery within a road. The change
reduces the work needed to find repeats and prepare a cut for ordering.

* Instead of hashing every eligible envelope, try four slots starting
  at an index derived from its last two bytes. A match always requires
  equality of the complete signed bytes. If all four slots hold different
  envelopes, look up the complete slice in an ordered map. Slots never
  change owners during the scan, so the first occurrence remains reachable
  even if every suffix is identical. Inputs shorter than two bytes start
  at slot zero. Size and transaction type restrictions are unchanged.
* In the presence of repeats, fill each skipped result from its first
  occurrence and restore the drop index on errors. The following iterator
  has one result per input. Only the ordinary drop handling removes entries.
* For a classical cut, build the metadata and parent nonces in one indexed
  parallel pass. Previously the nonce read traversed the metadata again
  and collected temporary chunks. A failed read aborts before ordering,
  including when the fee would have disqualified the bid. The ranked SIP-5
  path is unchanged.

### Paired roads

Each row covers 160 paired roads with an empty sender cache. The percentages
are median changes in elapsed time relative to the preceding executor.
Both builds recovered the same number of senders on every road. Each build
processed 560,000 signed inputs across the seven synthetic repeat rates.

| Repeat share | Recoveries per road | Decode | Plan | Whole road | Faster roads |
|---:|---:|---:|---:|---:|---:|
| 0% | 500 | −2.9% | −4.4% | −2.9% | 94 |
| 1% | 495 | −2.5% | −6.7% | −3.6% | 107 |
| 5% | 475 | −6.2% | −8.4% | −5.6% | 114 |
| 10% | 450 | −4.1% | −5.5% | −4.6% | 101 |
| 25% | 375 | −2.1% | −4.6% | −2.8% | 94 |
| 50% | 250 | −3.7% | −7.3% | −5.4% | 108 |
| 90% | 50 | −1.6% | −6.1% | −2.6% | 88 |

Across 1,120 pairs, the median reductions were 3.2% in decode, 6.7% in
planning and 3.7% in whole-road time. The new build won 706 pairs and
took 4.4% less time in aggregate. The 1% comparison measures an improvement
over the earlier duplicate detector. Neither arm disables duplicate reuse.

### Concurrent follower

The [paired timings](erc20-materialisation-wall.csv) cover 96 pairs of
20,000 distinct inputs across the same six ERC-20 schedules. Each build
processed 1.92 million calls. Throughput changes use old elapsed time
divided by new elapsed time, within each pair or pooled across the row.

| Sender cache | Old seconds | New seconds | Median throughput change | Pooled change | Wins |
|---|---:|---:|---:|---:|---:|
| Empty | 14.213 | 13.815 | +5.2% | +2.9% | 28/48 |
| Full | 6.597 | 6.562 | +1.6% | +0.5% | 27/48 |
| Both | 20.810 | 20.377 | +4.0% | +2.1% | 55/96 |

Cold throughput improved at the median in both sets of runs, by 6.0%
and 3.9%. With the cache full, it fell 2.0% in the first set and rose
5.3% in the second. The evidence for a warm improvement is weak.

Planning outside the engine took 12.2% less time at the paired median.
Concurrent decode took 2.3% longer overall and 9.2% longer with the cache
full. Engine time rose 16.6% on cold replays. These are elapsed times on
overlapping worker pools. They cannot be added to predict wall time.

### Timing the overlap

A separate cold check used `blend-erc20`, `multi-held`, `multi-8`
and `skew-8` with `PROFILES=inline,0` and two passes in each direction.
The inline control decodes the next road synchronously. Each profile
had 16 old versus new pairs.

With inline decode, median time in the engine fell 5.5%. With
concurrent decode it rose 43.1%, while planning outside the engine
fell 27.2%. Overall median throughput improved 3.8% inline and 6.2%
with overlap. Pooled throughput changed by −3.2% and +1.7% respectively.
This suggests scheduling affects how long the VM waits for CPU.
It does not establish a change in the amount of VM work.

On the same four fixtures with only the new build and `PROFILES=0`,
comparing seven recovery workers with eight gave 2.5% higher median
throughput, 3.8% higher pooled throughput and 10 wins out of 16.
Median engine time fell 4.7%. Each configuration stalled once in
624 opportunities. Both launch orders favoured seven, but this is
a small sample on one CPU allocation. Pool defaults are unchanged.
Reproduce with `AXION_RECOVER_THREADS=8` and
`--candidate-env AXION_RECOVER_THREADS=7`, then reverse both the
thread counts and fixture list.

### Reproduction and checks

Use the [repeat comparison](#reproduce-the-comparisons) with `OLD`
built at `ad50b74` and `NEW` at `8758c6f`. Both wrappers now set
`EXPECT_RECOVERIES=unique`. Use a single series with
`up="0 1 5 10 25 50 90"` and `down="90 50 25 10 5 1 0"`. Use the same
two sets of six-fixture follower runs as before. Each uses eight
workers in each pool, bulk priority, roads of 500 calls, engine
timing enabled and two passes in each direction.

For the additional `CHECK_OUTPUT=1` runs, keep the same fourteen
distinct fixtures. Then run `blend-erc20`, `multi-8` and `transfer-one`
at each of 1%, 25% and 90% repeats. These checks cover 460,000 signed
inputs. All outcomes matched sequential execution and the two builds
agreed on gas, counts and five hashes. The unit tests also cover wrapped
probes, colliding suffixes, the overflow tree, malformed repeats and a
parent read error on a bid below the fee floor.

## Recovery contention and VM write buffers

This experiment compared `1bd03f5` with `dce6a65` using eight workers
per pool. The branch retains the original allocation strategy.
In the candidate, a private contract queue or independent
payment partition owns one write buffer for its lifetime. Each VM call
clears it before any refusal can return. The worker drains the entries
into its usual checks, retaining the capacity. A failed speculative
queue still loses all its local writes. Ordinary speculative jobs that
transfer ownership of the vector to versioned memory keep that ownership.

A regression test deliberately leaves the first transaction's writes
in the buffer, forces a gas-limit refusal, then executes a third sender.
It checks both that no earlier writes survive and that the buffer retains
its capacity.

### Allocations and execution time

The [buffer counts](worker-buffer-counts.csv) come from a separate
instrumented pass. For each nonempty write set, record the capacity
before and after `Block::writes`. A zero starting capacity means an
initial allocation. Otherwise count a reuse and record whether capacity
increased. Take counter differences around each road. The old code
started at zero for every call, so its initial allocation count for the
same work is the number of nonempty sets. These counts cover only the
write vector. Each queue retains its peak capacity until it finishes.

| Workload | Nonempty sets | Initial allocations | Reuses | Reuses requiring growth |
|---|---:|---:|---:|---:|
| Mixed ERC-20 | 117,788 | 5,913 | 111,875 | 0 |
| Native transfers | 100,000 | 1,600 | 98,400 | 0 |
| Both | 217,788 | 7,513 | 210,275 | 0 |

The timings below exclude counters. Each pair uses the same signed
road in both builds. A negative time change is faster.

| Workload | Pairs | Median engine time change | Engine wins | Pooled engine time change | Median whole road time change | Pooled whole road time change |
|---|---:|---:|---:|---:|---:|---:|
| Mixed ERC-20 | 480 | −3.33% | 272 | +4.94% | −2.14% | +0.53% |
| Native transfers | 400 | −3.84% | 218 | −2.48% | +0.86% | +0.18% |
| Both | 880 | −3.73% | 490 | +2.62% | −0.72% | +0.39% |

Median engine time fell in both launch orders, by 4.9% and 2.7%.
The pooled result is sensitive to one road. In the reverse run on
`multi-8`, road 21 took 12.209 ms in the old engine and 75.980 ms
in the new one. Omitting that pair changes pooled engine time across
the two workloads from +2.62% to −1.33%. The table includes every pair.

### Concurrent follower

The [follower timings](erc20-workers.csv) pair 20,000 distinct signed
ERC-20 inputs per replay. The first two sets each use both sender
cache profiles. Across them, each build processed 1.92 million inputs.
Throughput ratios use old wall time divided by new wall time. The pooled
ratio uses the sums of both times across the same pairs.

| Sender cache | Old seconds | New seconds | Median throughput change | Pooled change | Wins |
|---|---:|---:|---:|---:|---:|
| Empty | 19.292 | 21.285 | −0.67% | −9.36% | 23/48 |
| Full | 8.877 | 8.584 | +0.28% | +3.41% | 26/48 |
| Both | 28.169 | 29.869 | +0.08% | −5.69% | 49/96 |

Cold median throughput changed by −2.25% and +0.44% in the two sets.
Pooled cold throughput fell in both, by 8.86% and 10.12%. The largest
gap was on `multi-held`, where one replay took 300 ms on the baseline
and 884 ms with reuse. Both runs count in full.

A third set with only the empty cache and four passes per direction
gave 21 wins in 48 pairs. Median throughput fell 2.24% and pooled
throughput fell 3.20%. Across all 96 cold pairs throughput fell 1.65%
at the median and 6.95% pooled. The shared host had nine logical CPUs
and variable load. The timings do not establish the cause of the loss.
With the pooled loss repeated in all three sets, `04610c4` restored
the original code. The buffer experiment remains available at
`dce6a65`.

### Recovery scheduling experiments

Seven recovery workers versus eight gave −0.2% median throughput with
an empty sender cache and +2.3% with a full cache in a fresh 16 pairs
per profile. Pooled throughput fell 2.2% and 3.4% respectively.

In separate experiments, limiting decode parallelism with one queued
road raised cold input stalls from 1 to 165 out of 312 opportunities.
Waiting for two queued roads still raised stalls from 1 to 10. A more
selective rule required four waiting roads and a previous blocked send
that took longer than the preceding decode. Only then did it set the
minimum Rayon job length to 250 inputs on a road of 500.

On `blend-erc20` and `multi-8` that rule gained 10.6% and 10.5% at the
median in eight pairs per cache profile. Reversing the profile order
and adding `multi-held` and `skew-8` gave −0.9% and −2.9% across 16
pairs per profile. The branch retains the existing pool sizes and
scheduling. The scheduling prototypes ran in the benchmark harness only.

### Reproduction

Use the [mixed signed fixtures](../../axion-blockstm/README.md#replaying-mixed-recipients)
and the existing paired scripts. Run the six mixed ERC-20 fixtures
in this order, `blend-erc20`, `multi-held`, `multi-2`, `multi-8`,
`multi-16` and `skew-8`. Append `transfer`, `transfer-one`,
`transfer-hub`, `transfer-fan` and `transfer-hub-wide`. Use
`FOLLOW_PLAN=1`, arm 1, 20,000 inputs per fixture, 500 per road, eight
workers and one pass. Reverse both fixture and binary order for the
second run. Leave repeat and cache overrides unset.

For the additional outcome check, run those eleven fixtures once with
`CHECK_OUTPUT=1` and append `erc20-disjoint`, `erc20-shared`,
`erc20-transfer`, `partial-disjoint`, `clob-shared` and `flow-zipf`.
The two builds matched sequential execution and agreed on gas, counts
and five hashes across 340,000 inputs.

For the follower, use the test allocator from the
[sealing comparison](#reproduce-the-comparison) in both disposable
checkouts. Copy this revision's `overlap.rs` to both. The measured
builds used `pq` with the benchmark enabled for engine 1 alone. Remove
the test's `exact-repair` feature guard, import of `BlockStm` and
`ExactRepair` and mode 51 selection in both builds. For the local
sender cache use `chain.senders.keep(tx.tx().hash, tx.tx().sender, 1)`
and `METRICS.senders_taken` in place of `keep_forwarded` and
`forwarded_senders_taken` in the replay. Set `AXION_FOLLOW_ORACLE=1`.
The paired logs agreed on every recorded reference.

Use the six mixed ERC-20 fixtures with `AXION_FOLLOW_BULK=1`,
`AXION_FOLLOW_ENGINE_TIME=1`, `ENGINE=1`, `ROAD=500`,
`PASSES=2` and `PROFILES=0,100`. Reverse
both binary and fixture order for the second run. Repeat both runs
with `PROFILES=100,0`. Pair individual replays by fixture, direction,
pass and cache coverage within each set. For the third set, use
`PROFILES=0` and `PASSES=4` in both directions.

## Parent reads and receipt sealing

The baseline is `1b1e2c1`. Commit `259bb21` changes parent reads and
`aa6a94f` adds the seal changes.

* Private contract queues and independent payment partitions read an
  immutable parent. When a prefix has executed, its overlay is part of
  that parent. Workers keep their own speculative writes and fees until
  certification. They no longer allocate a 64-shard version table or
  per-transaction write lists and fee locks. A lookup can go straight
  to the parent. The ordered publisher still allocates versions even
  with no scheduler jobs. It needs to observe writes in its prefix.
* The sealer projects each executed receipt directly into a leaf hash.
  This removes an intermediate vector of receipt headers. Serial
  Merkle levels reuse the input array, writing each parent only after
  consuming both children. An unpaired child moves up unchanged.
  Parallel levels still write to a separate array. The wire encoding
  and 96-bit price bound remain unchanged.

### Isolated stages

Each comparison uses the same eleven signed workloads, eight workers,
500 inputs per road, 40 roads per workload and both launch orders.
The table reports median paired changes in elapsed time. The last
column uses the sums of elapsed times. Negative values are faster.

| Change | Workload | Road pairs | Engine | Seal | Whole road | Whole road wins | Pooled whole road |
|---|---|---:|---:|---:|---:|---:|---:|
| Parent reads | ERC-20 | 480 | +0.27% | −3.06% | +0.31% | 237 | −1.82% |
| Parent reads | Native | 400 | −31.15% | +0.11% | −4.76% | 286 | −7.57% |
| Sealing | ERC-20 | 480 | +0.21% | −0.29% | +1.01% | 223 | +0.21% |
| Sealing | Native | 400 | −1.52% | −2.87% | −2.13% | 234 | −3.74% |
| Both | ERC-20 | 480 | −0.83% | +0.15% | −0.77% | 251 | −0.51% |
| Both | Native | 400 | −31.28% | −4.10% | −4.32% | 270 | −4.97% |

The clearest improvement is native execution. Across the two launch
orders the combined change reduced median native engine time by 31.7%
and 30.7%. Median whole-road time fell 4.3% in both. The corresponding
ERC-20 whole-road changes were +1.1% and −2.5%. The isolated results
do not establish a consistent ERC-20 speedup. The seal-only run removed
the copy but its median ERC-20 seal time barely changed.

### Concurrent follower

The `local` rows in the [paired timings](parent-and-seal-wall.csv)
compare both changes together against the baseline. Each pair uses 20,000 distinct inputs
and 40 roads. Across 176 pairs each build processed 3.52 million
signed inputs. The throughput changes use old wall time divided by
new wall time, within each pair or pooled across the row. Positive
values are faster.

| Workload | Sender cache | Old seconds | New seconds | Median throughput change | Pooled change | Wins |
|---|---|---:|---:|---:|---:|---:|
| ERC-20 | Empty | 20.358 | 19.477 | +3.37% | +4.52% | 30/48 |
| ERC-20 | Full | 8.883 | 9.311 | −3.73% | −4.59% | 23/48 |
| ERC-20 | Both | 29.241 | 28.788 | +2.13% | +1.58% | 53/96 |
| Native | Empty | 19.003 | 20.274 | +5.31% | −6.27% | 28/40 |
| Native | Full | 8.787 | 7.285 | +12.51% | +20.62% | 27/40 |
| Native | Both | 27.790 | 27.558 | +6.69% | +0.84% | 55/80 |
| All | Both | 57.032 | 56.346 | +3.69% | +1.22% | 108/176 |

These were paired synthetic replays on a shared nine-CPU host. The
first set gained 4.91% pooled across workloads. The second lost 0.98%.
Median throughput rose in both sets, by 4.36% and 2.91%. The median
concurrent engine time fell 27.33% for native transfers and 2.24%
for ERC-20. The stages overlap, so their savings cannot be added.

Two results warrant caution. With a full sender cache, pooled ERC-20
throughput fell in both sets, by 8.25% and 1.23%. Removing any one
cached ERC-20 pair still gave a loss between 2.6% and 6.4%. Cold native
throughput improved at the median in both sets, but pooled throughput
rose 7.06% in the first and fell 11.30% in the second. Dropping any one
cold native pair gives a pooled change between −10.6% and +0.9%.
Every pair is included in the table.

### Correctness checks

With `CHECK_OUTPUT=1`, both builds matched sequential VM results and
agreed on receipt counts, gas and the application, legacy, state,
receipt and BUD hashes on 1,194 paired roads. These covered 732,000
signed inputs per build, including repeated fixtures at different
sizes or engine settings.

* Run the previous 17 fixtures at 500 inputs per road in mode 1
  for 340,000 inputs.
* For `erc20-disjoint`, `erc20-shared` and `transfer-one`, replay
  each full 20,000-input fixture in mode 1 at road sizes 1,023,
  1,024, 1,025 and 2,049. Keep the final partial road. This adds
  240,000 inputs across the parallel leaf and parent thresholds.
* At 500 per road, replay `flow-holdout`, `transfer-tight`,
  `mix-erc20` and `partial-shared` in modes 1 and 51. The holdout
  has 16,000 inputs and the other fixtures have 20,000 each. This
  adds 152,000 inputs.

The unit tests also cover an empty tree, odd tails, mixed log counts,
the largest 96-bit gas price and refusal on overflow. A memory test
compares account and slot reads with an unpublished version table and
checks the ordinary publisher still forwards storage and fee writes.

### Reproduction

Use the [previous fixtures and replay setup](#recovery-contention-and-vm-write-buffers)
with the baseline and the indicated changes. For the parent-only run
apply just the changes under `crates/axion-blockstm`. For the seal-only
run apply just those under `crates/axion-giga`. Use a separate target
directory per build or force both crates to rebuild when switching.
Use the same [stage driver](../../axion-giga/examples/frontier/stages.py)
and keep `FOLLOW_PLAN=1` for every comparison.

For the concurrent replay use all eleven fixtures in each process.
Run `paired.py` with `PASSES=2`, `AXION_FOLLOW_ORACLE=1` and
`PROFILES=0,100`, then reverse both the fixture list and binary order.
Repeat the two invocations with `PROFILES=100,0`. Use the same
engine 1 test harness, local sender cache, mimalloc and bulk
priority on both sides. Each pair runs the same fixture, pass and
cache coverage. Keep the sequential gas and hash checks enabled.

### Standard follower check

The `forwarded` rows in the same CSV use the repository test binary
without the local-cache or allocator edits. This is a separate check
on a subset of the workloads. Build both revisions with
`cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run`.
Use the same eight workers per pool and the same replay flags as above
with `PROFILES=0,100` and two passes in each direction. Run
`blend-erc20`, `multi-held`, `multi-8`, `skew-8`, `transfer` and
`transfer-hub`, then reverse both the binaries and the fixture order.

| Workload | Sender cache | Median throughput change | Pooled change | Wins |
|---|---|---:|---:|---:|
| ERC-20 | Empty | +4.34% | +16.76% | 8/16 |
| ERC-20 | Full | −7.07% | +33.90% | 6/16 |
| Native | Empty | −2.74% | −18.03% | 3/8 |
| Native | Full | +4.08% | −1.23% | 5/8 |
| All | Both | −0.96% | +11.88% | 22/48 |

The forward order gained 27.38% pooled and the reverse order lost
10.83%. Two cached baseline replays of `blend-erc20` in the same process
took 679 ms and 139 ms. The local and forwarded replays agreed on all
sequential references for the common workloads. The timing spread and
the reversal by launch order leave end-to-end throughput unresolved.
Cached ERC-20 lost at the median in both harnesses. A useful next test
is to isolate the two changes on reserved cores with a full cache.

## Private VM queues on ERC-20

The branch keeps the original queue policy. Two experimental builds
changed how Block-STM assigned work after a sequential prefix. Both
kept the lane boundaries from `c56f00e` and gave consecutive lanes
disjoint slices of the ordered outcome array. For a 498-call
consecutive suffix on eight workers, this eliminated 498 lane indices
and 32 vectors of output references. Grouped arguments and schedules
supplied by the research publisher kept their indexed queues. Both
builds reduced the initial slot allocation from eight cells per call
to two, with space for all predicted balances and room to grow. The
read, write, balance and gas checks stayed the same.

* **Paired** (`b9d3c98`) sets a minimum of two consecutive lanes per
  Rayon job when there are at least twice as many lanes as workers.
  For 32 consecutive lanes this cuts VM construction from 32 to at
  most 16. A job reuses its VM only after the previous lane has
  removed its slot map from the VM and passed its boundary checks.
* **Slices** (`6c34366`) restores independent scheduling and a fresh VM
  per lane. It keeps direct output placement and the smaller initial
  slot allocation.

The [follower samples](erc20-private-queues.csv) pair 20,000 signed
inputs per build and replay. Both variants were compared directly
with `c56f00e` in separate runs. A positive percentage means higher
throughput. The median uses the per-pair ratio of baseline time to
candidate time. The pooled result divides the sums of elapsed times.
All cached combines the full-cache rows of the two series for that
variant. Neither metric excludes slow replays.

| Queue policy | Series | Sender cache | Median engine | Pooled engine | Engine wins | Median follower | Pooled follower | Follower wins |
|---|---|---|---:|---:|---:|---:|---:|---:|
| Paired | Mixed | Empty | +1.35% | −4.83% | 26/48 | +0.59% | −4.78% | 25/48 |
| Paired | Mixed | Full | +2.42% | +1.20% | 25/48 | −3.20% | −7.17% | 19/48 |
| Paired | Full only | Full | −1.36% | −3.14% | 69/144 | −3.41% | −5.61% | 66/144 |
| Paired | All cached | Full | −0.99% | −2.20% | 94/192 | −3.41% | −5.94% | 85/192 |
| Slices | Mixed | Empty | +2.03% | −4.86% | 13/24 | −1.71% | −4.28% | 11/24 |
| Slices | Mixed | Full | +0.78% | −2.79% | 12/24 | +1.53% | +1.49% | 12/24 |
| Slices | Full only | Full | −2.28% | −9.03% | 44/96 | −2.99% | −9.48% | 42/96 |
| Slices | All cached | Full | −1.79% | −8.10% | 56/120 | −2.82% | −8.13% | 54/120 |

Neither variant improved cached follower throughput reliably. For
Paired, the median fell 4.14% in forward order and 2.14% in reverse
order. For Slices, it fell 5.01% and 2.40%. The machine was shared.
In the full-only Slices runs, baseline median wall time went from
427 ms to 138 ms across the two orders. The large spread means the
observed losses are poor estimates of a production penalty. The
results give no reason to replace the original scheduler.

### Why dropping the VM count was insufficient

In a separate staged comparison of **Paired** against `c56f00e`,
the median engine throughput rose 1.53% across 1,920 pairs of
500-input roads. The pooled change was +0.92%. Timing all stages
together gave +0.11% at the median and −2.62% pooled. Order mattered.
The engine median was −4.48% when the baseline ran first and +10.02%
when the candidate ran first, with 960 pairs each way.

For these fixtures, a repeated recipient with more than 63 of 500
calls triggers consecutive lanes. Otherwise the groups fit one
worker's share. Counting each road individually gave +3.38% median
engine throughput on consecutive lanes (630/1,152 wins) and +0.26%
on indexed queues (386/768). Eight of the forty roads in each of
`blend-erc20` and `multi-held` used indexed queues. Both builds
certified the same 942,304 calls out of 960,000 inputs. Neither
build discarded any prefix work or private calls.

### Reproduce the private queue comparison

Use Rust 1.101.0 and the unmodified release test binaries with
`pq,exact-repair` as in the [standard follower check](#standard-follower-check).
Run `paired.py` with `ENGINE=1`, `ROAD=500`, `AXION_FOLLOW_ORACLE=1`,
`AXION_FOLLOW_ENGINE_TIME=1`, `AXION_FOLLOW_BULK=1` and eight threads
in each of the execution, recovery and sealing pools. Use the forwarded
sender cache and the default test allocator. Set `AXION_FOLLOW_BENCH`
to the comma-separated paths for `blend-erc20`, `multi-held`, `multi-2`,
`multi-8`, `multi-16` and `skew-8` in that order. Run each series twice,
reversing both fixture and binary order on the second invocation.
The mixed series uses `PROFILES=100,0`, with four passes for Paired
and two for Slices. The full series uses `PROFILES=100`, with twelve
passes for Paired and eight for Slices. Set `PASSES` on each invocation.

Use [stages.py](../../axion-giga/examples/frontier/stages.py) with
`FOLLOW_PLAN=1`, the same two build orders and fixture lists, and
`20000 500 8 4 1` for the Paired staged comparison. For correctness, run
`CHECK_OUTPUT=1` separately with one pass to compare each outcome
against sequential execution. Both drivers also check gas and five
hashes per road. The staged driver checks receipt counts.

## ERC-20 follower worker pools

On a shared host with nine logical CPUs, six execution workers, eight
recovery workers and two sealing workers improved the median replay
throughput on cached ERC-20 calls. Other workloads lost throughput.
The branch keeps the existing node defaults.

The baseline was **9/8/8**, the follower defaults at this CPU budget.
The three counts are execution, sender recovery and sealing, in that
order. We set them explicitly for both arms. To test **6/8/2** on a
follower, set these variables before starting the process.

```sh
export RAYON_NUM_THREADS=6 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=2
```

### Signed ERC-20 replays

Each [recorded pair](follower-worker-pools.csv) compares the same
release test binary in two processes on 20,000 signed inputs.
Positive throughput changes mean faster replays. The median uses
baseline wall time divided by test wall time, minus one, for each
pair. The pooled result uses the sums of those times. CPU saving is
one minus test CPU time divided by baseline CPU time. All 404 pairs
are included in the CSV.

| Pools | Sender cache | Pairs | Median throughput | Pooled throughput | Faster runs | Median CPU saving | Lower CPU runs |
|---|---:|---:|---:|---:|---:|---:|---:|
| 6/8/2 | 0% | 72 | +2.87% | +0.48% | 44 | +5.80% | 54 |
| 6/8/2 | 50% | 48 | +7.65% | +17.28% | 33 | +10.37% | 45 |
| 6/8/2 | 100% | 72 | +11.97% | +10.67% | 47 | +19.37% | 64 |
| 6/2/2 | 0% | 12 | −42.58% | −38.39% | 0 | +19.16% | 11 |
| 6/2/2 | 50% | 12 | −28.80% | −26.28% | 2 | +17.30% | 9 |
| 6/2/2 | 75% | 12 | −1.45% | +6.25% | 6 | +19.00% | 12 |
| 6/2/2 | 90% | 12 | +12.00% | +13.61% | 9 | +21.48% | 12 |
| 6/2/2 | 100% | 60 | +14.00% | +21.32% | 48 | +26.17% | 57 |

With a full cache, 6/8/2 gained 9.66% at the median in forward
order and 12.81% in reverse. Median planning time outside the engine
fell 20.76% and apply time fell 22.89%. Engine time increased 1.97%
and sealing took 45.37% longer, but the median wait for sealing was
zero under both settings. Sealing overlaps the next plan. These
intervals cannot be added. With an empty cache, the pooled gain was
only 0.48% and the reverse order lost 0.71%.

With two recovery workers, the consumer stalled 418 times in 468
opportunities on empty-cache replays, 214 times at 75% coverage and
once at 90%. The baseline had no stalls in those runs. Saving CPU
can cost throughput if recovery cannot feed the executor.

### Limits and controls

The four additional workloads together lost 19.65% median throughput
with a full cache and 5.03% with an empty cache on 6/8/2. There were
16 pairs per profile. On `flow-zipf` the candidate lost all four
full-cache comparisons. A smaller execution pool also changes the
Block-STM worker count and the threshold for grouping repeated
recipients. The measurements do not separate that change from CPU
competition. These are offline follower replays, with no network,
consensus, disk or live admission load.

On the three-workload subset, reducing only the execution pool gave
+21.89% at the median with a full cache and −12.30% with an empty
one. Reducing only the sealing pool gave −6.18% and +11.66%
respectively. These comparisons have just 12 pairs per profile.
Running identical 9/8/8 settings on both sides also produced large
median differences, −15.05% with a full cache and −11.33% with an
empty one. The smaller trials alone cannot establish the contribution
of each pool.

### Reproduce the worker pool comparison

Use the Linux release test executable from `2639b03`, built with
`cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run`.
Both sides use engine 1, the system test allocator, the forwarded
sender cache and bulk worker priority. For example, with `BIN` set
to the executable and `LOADS` to the signed fixtures, run the
forward half of the `steady` series as follows.

```sh
export ENGINE=1 ROAD=500 PROFILES=0,50,100 PASSES=4
export AXION_FOLLOW_BULK=1 AXION_FOLLOW_ORACLE=1
export AXION_FOLLOW_ENGINE_TIME=1 AXION_FOLLOW_CPU_TIME=1
export RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
export AXION_FOLLOW_BENCH="$LOADS/blend-erc20,$LOADS/multi-held,$LOADS/multi-2,$LOADS/multi-8,$LOADS/multi-16,$LOADS/skew-8"
python3 -B crates/axion-pipeline/bench/paired.py "$BIN" "$BIN" steady-fwd \
    --candidate-env RAYON_NUM_THREADS=6 --candidate-env AXION_RECOVER_THREADS=8 \
    --candidate-env AXION_SEAL_THREADS=2 --samples
```

For the reverse half, reverse the fixture list, swap baseline and
candidate settings and use a new directory. The driver alternates which
process runs first. The CSV always labels 9/8/8 as `base` after restoring the
orientation of the reverse runs. Pool codes omit the separators.
The sequential gas reference and five hashes matched on every road.

The six workloads above form the full set. The subset includes
`blend-erc20`, `multi-8` and `skew-8` in that order. The additional
workloads are `transfer`, `transfer-hub`, `clob-shared` and `flow-zipf`.
Each series ran in both directions. The table above combines `wide`
with `steady` and `compact` with `mix`. At full coverage the latter
therefore gives more weight to the subset.

| Series | Test pools | Fixtures | Profiles in order | Passes per direction |
|---|---|---|---|---:|
| compact | 6/2/2 | Full | 100 | 4 |
| wide | 6/8/2 | Full | 100, 0 | 2 |
| mix | 6/2/2 | Subset | 0, 50, 75, 90, 100 | 2 |
| steady | 6/8/2 | Full | 0, 50, 100 | 4 |
| hold | 6/8/2 | Additional | 100, 0 | 2 |
| exec | 6/8/8 | Subset | 100, 0 | 2 |
| seal | 9/8/2 | Subset | 100, 0 | 2 |
| control | 9/8/8 | Subset | 100, 0 | 2 |

### Interleaved copies under the same load

The large difference between identical settings in the separate
control series motivated a second full-cache check. Each of the
[48 comparisons](follower-pool-controls.csv) ran four copies of the
same binary, two at 9/8/8 and two at 6/8/2. Only one copy ran at
a time. Each process took each position once and followed every other
process once over four passes. We then reversed the fixture list and
process order. We checked all 192 replays against sequential execution.

For each comparison we summed the two times for each setting before
taking ratios. Median throughput rose **10.18%** with 6/8/2, with
32 wins in 48 comparisons. It rose 9.58% in forward order and 11.61%
in reverse. Median CPU time fell **18.80%**, with savings in 44 of
48 comparisons. Leaving out each workload in turn gave median gains
of 7.05% to 14.09% in throughput and 18.44% to 19.41% in CPU savings.

The signed median throughput difference between copy 1 and copy 2 was
−1.37% on 9/8/8 and −1.21% on 6/8/2. Individual runs were much
noisier. The median absolute difference in elapsed time divided by
the mean of the two copies was 29.47% and 30.42% respectively.
The CPU result was more consistent than the throughput estimate.

Run [pool_controls.py](pool_controls.py) with the full fixture list
and test binary above. It writes one row per comparison, with
zero-based positions and timings for all four copies.

```sh
python3 -B crates/axion-pipeline/bench/pool_controls.py "$BIN" pool-check
```

## Routing and planning at fixed worker counts

The [earlier pool experiment](#erc-20-follower-worker-pools) reduced
VM parallelism and affected how Block-STM grouped transactions. Here
both builds run at **9 execution, 8 recovery and 8 sealing workers**
on the same shared nine-CPU Linux host. The baseline is `08f6e85` and the candidate is `d80aa34`.
The candidate changes two parts of the follower.

* Sealing records the [destination shard](../../axion-flat-state/README.md#routing-rows-during-sealing)
  for each physical row as it computes the lattice delta. Apply uses
  those destinations directly and batches adjacent shards to target
  roughly 256 rows per task on average.
* The executor gives Rayon a minimum split size of 64 for parent
  nonce reads and for receipt construction. Larger receipt batches
  also reuse the per-task log cache for more transactions.

The VM worker count, pool defaults and 32-row lattice chunks stay
unchanged. These comparisons measure the combined changes. Replays
exclude networking, consensus and durable storage.

### Full sender cache

The [cached comparisons](follower-fixed-width.csv) use two copies
of each build. Within each comparison we sum both copies' times
before taking ratios. Throughput change is baseline wall time divided
by candidate wall time, minus one. The pooled figure uses the total
times across a group. Savings are one minus candidate time divided by
baseline time. All columns except pooled throughput and counts report
paired medians. Planning outside the VM is plan time less engine time.

| Workload | Comparisons | Median throughput | Pooled throughput | Faster | CPU saved | Planning time saved outside VM | Apply time saved |
|---|---:|---:|---:|---:|---:|---:|---:|
| ERC-20 | 48 | +8.24% | +15.98% | 38 | +3.27% | +16.44% | +35.63% |
| Controls | 32 | +15.43% | +12.05% | 22 | +8.65% | +16.64% | +36.74% |
| `blend-erc20` | 8 | +20.84% | +21.40% | 6 | +3.04% | +12.91% | +25.45% |
| `multi-held` | 8 | +5.45% | +9.64% | 6 | −1.21% | +6.42% | +41.73% |
| `multi-2` | 8 | +38.07% | +29.54% | 7 | +3.74% | +27.87% | +42.74% |
| `multi-8` | 8 | +5.30% | +0.28% | 6 | +8.34% | +8.57% | +36.33% |
| `multi-16` | 8 | +7.65% | +26.59% | 7 | +11.20% | +20.53% | +40.89% |
| `skew-8` | 8 | +1.35% | +16.55% | 6 | −2.42% | +15.15% | +33.16% |
| `transfer` | 8 | +19.96% | +33.14% | 7 | +13.08% | +16.64% | +38.79% |
| `transfer-hub` | 8 | +16.35% | +7.69% | 5 | +7.36% | +13.00% | +44.40% |
| `clob-shared` | 8 | +9.18% | +12.50% | 5 | +12.29% | +16.12% | +34.40% |
| `flow-zipf` | 8 | +12.03% | +8.18% | 5 | +0.98% | +17.65% | +39.68% |

ERC-20 apply time fell in 42 of 48 comparisons. Engine time rose
0.62% at the median and sealing time rose 9.66%. The two stages
overlap. The sum of waits for sealing divided by total wall time was
1.83% for each build. On the other four workloads that ratio rose
from 0.82% to 1.38%. In particular, `flow-zipf` won five of eight
comparisons at the original execution width.

The magnitude is sensitive to scheduling. On ERC-20 the median
throughput gain was 9.29% in forward order and 7.48% in reverse.
Grouping by which build ran first within each comparison gave
4.90% baseline-first and 15.08% candidate-first. Dropping each
workload in turn gave gains from 6.05% to 9.29%.

Two identical baseline processes differed by 21.66% in signed median
throughput on ERC-20. The candidate copies differed by −0.39%. The
median absolute wall-time difference divided by the two copies' mean
was 33.85% and 28.80% respectively. Comparing each baseline copy
separately with each candidate copy gave four positive median
throughput changes, from 5.45% to 20.20%. The reduction in apply
time was more consistent, from 27.69% to 37.47%.

### Empty and partial sender cache

The [lower-coverage checks](follower-fixed-width-mixed.csv) alternate
one process per build. Each row compares the same fixture, profile
and pass. The smaller sample and lack of duplicate processes make
these results less precise than the full-cache comparison.

| Workload | Comparisons | Median throughput | Pooled throughput | Faster | CPU saved | Planning time saved outside VM | Apply time saved |
|---|---:|---:|---:|---:|---:|---:|---:|
| ERC-20, 0% | 24 | −1.63% | +2.16% | 11 | +3.48% | +17.04% | +26.31% |
| ERC-20, 50% | 24 | +5.49% | −3.50% | 14 | −0.65% | +8.05% | +27.07% |
| Controls, 0% | 16 | −6.81% | +7.13% | 6 | +2.90% | +5.94% | +44.71% |
| Controls, 50% | 16 | +15.02% | +21.30% | 11 | +8.46% | +13.06% | +47.89% |

In these pairs the empty-cache medians and pooled results disagree.
With ERC-20 and an empty cache, time inside the engine rose 22.82%
at the median while apply time fell 26.31%. At half coverage the
median ERC-20 throughput rose 5.49% and pooled throughput fell
3.50%. The speedup at full coverage does not transfer reliably to
lower coverage.

### Empty-cache repeat with duplicate processes

The disagreement in the empty-cache pairs prompted a second check,
using the [four-process design](follower-fixed-width-cold.csv) from
the full-cache comparison. It ran separately, with a different
background load. The two empty-cache series are reported separately.

| Workload | Comparisons | Median throughput | Pooled throughput | Faster | CPU saved | Planning time saved outside VM | Apply time saved |
|---|---:|---:|---:|---:|---:|---:|---:|
| ERC-20 | 48 | +7.26% | +10.08% | 36 | +2.85% | +20.36% | +26.33% |
| Controls | 32 | +7.89% | +6.63% | 21 | +3.61% | +14.48% | +37.52% |
| `blend-erc20` | 8 | +7.25% | +3.90% | 5 | +0.58% | +21.04% | +32.83% |
| `multi-held` | 8 | +13.59% | +29.02% | 7 | +5.22% | +16.01% | +27.47% |
| `multi-2` | 8 | +5.49% | +4.87% | 6 | +1.45% | +25.72% | −16.06% |
| `multi-8` | 8 | +6.59% | +11.04% | 7 | +3.55% | +22.70% | +33.41% |
| `multi-16` | 8 | +2.51% | −1.43% | 5 | +1.42% | +11.33% | +13.64% |
| `skew-8` | 8 | +7.80% | +10.56% | 6 | +6.08% | +24.68% | +13.15% |
| `transfer` | 8 | +10.82% | +25.84% | 7 | +5.17% | +23.49% | +42.96% |
| `transfer-hub` | 8 | +1.49% | −0.37% | 4 | +1.65% | +11.81% | +29.50% |
| `clob-shared` | 8 | +9.05% | +9.10% | 7 | +5.07% | +18.82% | +42.17% |
| `flow-zipf` | 8 | −2.40% | −1.34% | 3 | +2.04% | +5.83% | +26.19% |

The repeat favoured the new build on ERC-20 in both directions,
by 5.56% and 11.35% at the median. Leaving out one workload at a
time gave gains between 6.59% and 7.54%. The median absolute gap
between copies fell to 7.67% for the baseline and 9.44% for the
candidate. The original paired run and this repeat differ enough
that we cannot infer a general cold-cache improvement.

Planning outside the VM was faster in 44 of 48 ERC-20 comparisons,
but engine time rose 18.42% at the median and fell in only eight.
On cold `flow-zipf`, the candidate won three of eight comparisons and
lost 2.40% throughput at the median. It spent 26.19% less time
applying state and 8.67% longer in the engine. Recovery overlaps
execution, so these elapsed times alone cannot establish what caused
the slowdown.

Across the three series, all 800 timed replays agreed with sequential
execution on gas, application hash, legacy hash, state hash, BUD hash
and receipt hash. This covers 32,000 road executions, including
repetitions of the same 400 fixture roads.

### Reproduce the fixed-width comparison

Build the baseline and candidate separately with Rust 1.101.0 on Linux
using the command below. Copy each executable before rebuilding in the
same target directory. Set `BASE` and `TEST` to the paths of those copies.
The benchmark driver comes from the candidate revision.

```sh
cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run
BENCH=crates/axion-pipeline/bench
export AXION_FOLLOW_BENCH=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8 transfer transfer-hub clob-shared flow-zipf)
export AXION_FOLLOW_BENCH=${AXION_FOLLOW_BENCH%,}
FIXTURES=$AXION_FOLLOW_BENCH
python3 -B "$BENCH/pool_controls.py" "$BASE" full --candidate-binary "$TEST"

export ENGINE=1 ROAD=500 PROFILES=0,50 PASSES=2
export AXION_FOLLOW_BULK=1 AXION_FOLLOW_ORACLE=1
export AXION_FOLLOW_ENGINE_TIME=1 AXION_FOLLOW_CPU_TIME=1
export RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
python3 -B "$BENCH/paired.py" "$BASE" "$TEST" mixed-fwd --samples
export AXION_FOLLOW_BENCH=$(python3 -c "import os;print(','.join(reversed(os.environ['AXION_FOLLOW_BENCH'].split(','))))")
python3 -B "$BENCH/paired.py" "$TEST" "$BASE" mixed-rev --samples

export AXION_FOLLOW_BENCH=$FIXTURES
python3 -B "$BENCH/pool_controls.py" "$BASE" cold --candidate-binary "$TEST" --cache-pct 0
```

The two four-process CSVs are the driver outputs. For the paired runs the
CSV combines each directory's `samples.csv` with the baseline and test
labels restored in reverse order. Each timed replay covers
20,000 distinct inputs in 40 roads. The six ERC-20 fixtures come
first in the forward run. Controls use transfers, transfers to a
shared recipient, a shared order book and skewed flow.

## ERC-20 execution during sender recovery

Three revisions separate the changes. `0daf56a` adds optional timing to
the replay, `53553fb` uses each recipient's ordered positions to predict
balance boundaries and `881da85` sends private VM writes directly to the
lane. All three use nine execution workers, eight recovery workers and
eight sealing workers here.

A balance prediction used to scan the entire suffix for each tracked
first argument. The new loop skips positions already executed by the
prefix, then reads amounts only at that group's positions. It still
emits an opening and closing balance for every lane. A lane can read
the slot even when none of its calls name that recipient.

A private call now forwards sender accounts, fees and target slots to
its own speculative state. Ordinary STM still collects the writes for
publication. Both paths use the same balance checks and write conversion.
The private path drops the whole trial if a later write or read is
disallowed, or if certification fails. Tests cover a final deposit that
overflows after several empty lanes and a final outside account read
after valid storage updates.

### How much execution overlaps decoding?

Set `AXION_FOLLOW_OVERLAP_TIME=1` with `AXION_FOLLOW_ENGINE_TIME=1`.
The harness records two ordered lists of monotonic intervals and
intersects them after the replay. The decoder interval includes parsing,
sender recovery and waits inside the decode call. It excludes waiting
for queue space. This measures common elapsed time. It cannot tell
whether both threads were running on CPUs, or how much the overlap
caused any particular delay. The inline profile must report zero.

On the six ERC-20 fixtures with `53553fb`, the overlap accounted for
83.24% of engine time with a cold sender cache and 22.59% with a full
cache, summing durations across replays. With cold inputs, comparing
queued and inline decoding in the same fixture, pass and direction
gave **20.68% higher median throughput** for queued decoding. It won
21 of 24 comparisons even though the median engine time increase was
107.58%. The corresponding baseline results were +16.57% throughput
and +86.68% engine time. The inline comparison measures the value of
pipelining. Neither figure measures the gain from changing the VM.

### End-to-end signed follower replays

Each [follower pair](follower-engine-overlap.csv) compares two
20,000-transaction replays. The first comparison isolates the indexed
predictor, the second adds direct writes to the indexed build and the
last compares both changes together against the timing baseline.
All 448 timed replays agreed with the same sequential references on gas
and the application, legacy, state, BUD and receipt hashes. These cover
17,920 road executions from 320 distinct roads.

The six ERC-20 fixtures contribute 24 pairs per row below. Median
throughput uses the median of baseline wall time divided by candidate
wall time, minus one. The pooled result divides total times. CPU and
engine savings use the median fractional reduction in time. A positive
value means less time. The inline profile has a cold cache.

| Change | Sender cache | Median throughput | Pooled | Wins | CPU saved | Engine time saved |
|---|---|---:|---:|---:|---:|---:|
| Indexed | Cold | +1.56% | +1.46% | 16/24 | +1.89% | +3.34% |
| Indexed | Inline | −0.94% | +3.79% | 11/24 | +0.48% | −1.34% |
| Indexed | Full | −2.18% | −0.66% | 9/24 | −1.40% | +0.81% |
| Direct writes | Cold | −0.28% | +6.04% | 12/24 | −2.36% | −0.60% |
| Direct writes | Full | +8.50% | +6.25% | 17/24 | +4.19% | +8.35% |
| Combined | Cold | +7.60% | +15.81% | 15/24 | −0.76% | +10.85% |
| Combined | Full | +8.17% | +15.99% | 14/24 | −0.99% | +10.09% |

The combined cold result was +10.27% forward and +4.60% in reverse.
Dropping any one ERC-20 fixture left a median between +4.60% and +8.63%.
However, separating pairs by which build ran first gave −2.08% when
the baseline ran first and +10.27% when the candidate ran first.

With a full cache, the combined result was +3.61% forward and +16.57%
in reverse. Dropping `multi-8` alone changed the median to −2.34%.
CPU time rose slightly at both cache levels. The separate comparisons
ran at different times on a shared host. Their percentages cannot be
added to predict the result of the combined run.

The two controls also show how noisy these measurements are. Cold
`transfer-hub` gained 72.23% at the median across just four pairs,
even though it does not use recipient prediction or private contract
writes. Fully cached `flow-zipf` lost 0.40% in four pairs. These runs
establish a reduction in temporary storage and repeated scans. The
size of any sustained throughput gain remains uncertain. Worker counts
and node defaults are unchanged.

### Work removed on the six signed ERC-20 fixtures

One pass covers 240 roads of 500 calls. Both revisions certified 116,943
private calls, with zero discarded calls or prefixes. The other 3,057
calls ran as opening prefixes. Direct delivery removes a temporary
write vector for each of those 116,943 private calls. Every transaction
still runs the VM.

The [road measurements](erc20-private-writes-roads.csv) include a bound
on prediction work. For these fixtures, count the repeated first ABI
arguments on each road. If the largest group has at most 56 members
(the ceiling of 500 divided by nine), the executor assigns queues by
argument and skips prediction. Otherwise the number of repeated groups
is `predicted`. This counts one group on 64 roads, two on 40 and eight
on 80. The remaining 56 roads skip prediction.

The old loop inspected `predicted × verified` suffix transactions per
road. The new groups are disjoint, giving an upper bound of `verified`
visits on roads with predictions and zero elsewhere. Use the actual
verified suffix length after canonical ordering. Across the 240 roads,
**370,540 inspections fall to at most 89,055**, a reduction of at least
75.96%. This counts only the transaction visits in the prediction loop.
Grouping, position lookup, prefix search and checking every lane
boundary still cost time.

### Isolated VM timing

The frontier driver alternated builds after every road. The combined
changes won 728 of 1,440 engine comparisons. Median engine throughput
rose 0.51% and pooled throughput rose 4.98%. Measuring all stages
together gave −1.21% median and +0.95% pooled.

Order dominated the VM measurement. Median engine throughput changed
by −10.51% when the baseline ran first and +11.86% when the candidate
ran first. To give each road and order equal weight, take the median
baseline-to-candidate engine time ratio for each order on that road,
then the geometric mean of the two ratios. The median of those 240
ratios gives **+0.09%** with 122 wins. There is no convincing isolated
VM speedup here.

Both builds matched the sequential gas, hashes and receipt counts
throughout. A separate `CHECK_OUTPUT=1` pass compared each individual
outcome against sequential execution for all 120,000 inputs per build.

### Reproduce the sender overlap and private write tests

Build each revision on Linux with Rust 1.101.0. Copy both executables
before changing revisions. The follower binaries are `BASE`, `INDEX` and
`DIRECT` in the order listed above. The corresponding first and last
frontier executables are `OLD` and `NEW`. Use the same signed fixtures as
the fixed-width comparison.

```sh
cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run
cargo build --release --locked -p axion-giga --features pq,exact-repair --example frontier

BENCH=crates/axion-pipeline/bench
LAB=crates/axion-giga/examples/frontier
export ENGINE=1 ROAD=500 PASSES=2
export AXION_FOLLOW_BULK=1 AXION_FOLLOW_ORACLE=1
export AXION_FOLLOW_ENGINE_TIME=1 AXION_FOLLOW_CPU_TIME=1 AXION_FOLLOW_OVERLAP_TIME=1
export RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
ERC=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8)
ERC=${ERC%,}
FIXTURES="$ERC,$LOADS/transfer-hub,$LOADS/flow-zipf"
reverse_fixtures() {
    python3 -c "import sys; print(','.join(reversed(sys.argv[1].split(','))))" "$1"
}
compare_replays() {
    export PROFILES="$1"
    AXION_FOLLOW_BENCH="$FIXTURES" python3 -B "$BENCH/paired.py" "$2" "$3" "$4-fwd" --samples
    AXION_FOLLOW_BENCH="$(reverse_fixtures "$FIXTURES")" python3 -B "$BENCH/paired.py" "$3" "$2" "$4-rev" --samples
}
compare_replays 0,inline,100 "$BASE" "$INDEX" index
compare_replays 0,100 "$INDEX" "$DIRECT" writes

export FOLLOW_PLAN=1
CHECK_OUTPUT=1 python3 -B "$LAB/stages.py" "$OLD" "$NEW" "$ERC" 20000 500 9 1 1 > check-roads.csv
python3 -B "$LAB/stages.py" "$OLD" "$NEW" "$ERC" 20000 500 9 3 1 > roads-fwd.csv
python3 -B "$LAB/stages.py" "$NEW" "$OLD" "$(reverse_fixtures "$ERC")" 20000 500 9 3 1 > roads-rev.csv
unset FOLLOW_PLAN
compare_replays 0,100 "$BASE" "$DIRECT" combined
```

The follower CSV combines the six `samples.csv` files. In both datasets
`base` is the earlier revision and `test` is the later revision, including
in reverse runs. The `first` column records which ran first. All durations
are in nanoseconds.


## Cached sender prefixes and worker contention

The follower used to distribute each road of distinct transactions
across recovery workers, even when every sender was already known.
Here eight recovery workers share nine logical CPUs with nine
execution workers and eight sealing workers.

The [new decoder](../../axion-executor/src/lib.rs) starts a road of
64 to 1,024 inputs on the current recovery worker. It continues in
order while the cache supplies a sender for each small classical
envelope. A miss runs the usual checked recovery for that transaction,
then Rayon decodes the remaining slice. Large inputs (over 4,096 bytes)
and other envelope types go directly into the parallel tail. A malformed
input that never reaches a sender lookup also ends the serial run.
The size limits are scheduling choices for this experiment.

Each lookup still consumes its entry exactly once. Results go into the
same preallocated buffer, with drop positions relative to the original
road. The existing duplicate path takes precedence. The change leaves
worker counts, verification, ordering and VM execution rules intact.

### Separating worker time from elapsed time

`AXION_FOLLOW_POOL_TIME=1` adds six Linux counters per replay. Before
the ready barrier the harness identifies each persistent worker by
broadcasting once to each Rayon pool. It reads the workers' procfs
`schedstat` counters before and after the replay, outside the wall timer.
The columns `exec_cpu_ns`, `recover_cpu_ns` and `seal_cpu_ns` sum time
running on a CPU. Their `_wait_ns` counterparts sum time runnable but
waiting for a CPU. Sleeping on an empty queue is excluded. Worker
times can exceed elapsed time. The process CPU timer also includes
the driver, decoder thread and other work outside those pools.

These counters include time spent stealing work. They cannot identify
which other worker caused a delay. Kernel scheduling statistics must
be available to interpret the waiting counters. The timing option is
off by default.

### Signed follower results

The [paired measurements](follower-cached-prefix.csv) compare the
instrumented baseline `c6d3fc0` with `efab1da`. Each replay processes
20,000 distinct signed inputs in 40 roads. The 50% profile alternates
misses and hits beginning with a miss. It tests the immediate handover
to parallel recovery. The unit test also covers later misses, malformed
inputs and the all-hit path.

The six ERC-20 fixtures contribute 24 pairs per cache level. Controls
are `transfer-hub` and `flow-zipf`, eight pairs together per level.
Throughput uses the median of baseline wall time divided by candidate
wall time, minus one. The pooled column uses the sums instead. Savings
use the median of one minus candidate time divided by baseline time.
Negative savings mean the candidate used more time.

| Workload | Cache | Throughput | Pooled | Wins | Process CPU saved | Decode elapsed saved | Recovery CPU saved | Recovery wait saved |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ERC-20 | 0% | +4.92% | +27.38% | 14/24 | +3.03% | +4.37% | +2.00% | +4.22% |
| ERC-20 | 50% | −2.28% | +7.51% | 11/24 | −0.71% | −3.55% | −0.76% | −2.56% |
| ERC-20 | 100% | +2.92% | −17.59% | 12/24 | +2.33% | +27.32% | +36.36% | +76.53% |
| Controls | 0% | +4.84% | +13.52% | 5/8 | +2.68% | +5.66% | +0.76% | +15.64% |
| Controls | 50% | +8.23% | −6.29% | 5/8 | −5.56% | +4.40% | −2.35% | +5.65% |
| Controls | 100% | +16.46% | +0.74% | 5/8 | +10.13% | +39.10% | +33.44% | +60.25% |

For fully cached ERC-20, recovery CPU fell in 22 of 24 pairs. Runnable
wait also fell in 22. Omitting each fixture in turn gave median CPU
savings of 31.93% to 38.49% in the recovery pool. The share of measured
engine time that overlapped decoding fell from 37.22% to 26.13%, using
total intersection time divided by total engine time for each build.

Throughput varied much more. At full coverage the forward median was
+7.90% and the reverse median was −4.15%. On the second reverse
`multi-8` pass the new decoder's replay took 616 ms against 147 ms,
with execution workers spending 3,521 ms runnable against 255 ms. All
observations are included. The waiting counters alone cannot explain
why this happened.

The cold ERC-20 median was +25.31% forward and +0.90% in reverse.
At half coverage both directions lost throughput at the median
(−2.28% and −2.04%). The decoder pays for the first recovery before
splitting the rest of the road. Cache coverage alone cannot predict
the amount of serial work, since the position of the first miss matters.

### Where the CPU time goes

The table uses the new build's 24 ERC-20 replays per cache level
from the paired run. Divide each pool's total CPU time by total
process CPU time. The remainder includes work on other threads and
differences in sampling boundaries.

| Cache | Execution workers | Recovery workers | Sealing workers | Remainder |
|---|---:|---:|---:|---:|
| 0% | 22.12% | 66.93% | 6.95% | 4.00% |
| 50% | 32.34% | 52.85% | 9.86% | 4.95% |
| 100% | 62.02% | 7.04% | 19.25% | 11.69% |

Recovery dominates with a cold or half-full cache. At full coverage
the execution pool accounts for the largest share. That pool also
does work outside the VM. These shares describe CPU use, and the
stages overlap in wall time.

### Four-process repeat with all senders cached

The [repeat](follower-cached-prefix-copies.csv) uses two processes per
build. Each process runs once in each position over four passes. We then
reverse fixture and process order and repeat. Each row sums the two
copies' times for each build before taking ratios. Eight comparisons
per fixture give 48 comparisons in total.

| Workload | Throughput | Pooled | Wins | Process CPU saved | Decode elapsed saved | Recovery CPU saved | Recovery wait saved |
|---|---:|---:|---:|---:|---:|---:|---:|
| All ERC-20 | +2.03% | +8.54% | 25/48 | +3.48% | +37.52% | +37.62% | +68.44% |
| blend-erc20 | +6.50% | +9.43% | 6/8 | +6.30% | +22.19% | +42.11% | +75.10% |
| multi-held | −6.66% | +6.44% | 3/8 | +3.80% | +0.40% | +43.73% | +73.56% |
| multi-2 | −3.84% | +0.61% | 3/8 | −0.03% | +43.03% | +36.44% | +48.55% |
| multi-8 | +7.63% | +33.31% | 5/8 | +1.55% | +43.42% | +37.86% | +59.08% |
| multi-16 | +35.49% | +44.01% | 6/8 | +10.39% | +58.47% | +36.73% | +45.46% |
| skew-8 | −29.23% | −23.50% | 2/8 | −7.42% | +40.19% | +13.51% | +13.51% |

Recovery CPU fell in 45 comparisons and decode time fell in 40.
Comparing each baseline copy separately with each candidate copy
gave four median recovery CPU savings between 37.37% and 39.69%.
The share of engine time spent overlapping decoding fell from 37.91%
to 15.95%. Process CPU savings were much smaller, at 3.48% overall.

Throughput won 25 of 48 comparisons. It rose 5.54% forward and fell
3.27% in reverse. The median absolute wall-time difference between
copies divided by their mean was 46.52% for the baseline and 31.14%
for the new decoder. The `skew-8` loss warrants attention, with six
losses in eight comparisons and a fall in pooled throughput too.
These shared-host results support lower CPU cost on fully cached
roads. They leave the end-to-end throughput effect unresolved.

Across both experiments, all 384 signed follower replays matched
sequential execution on every road. The builds agreed on gas and
the application, legacy, state, bud and receipt hashes for all 320
distinct roads. The 7.68 million timed transaction executions include
repeated inputs across runs. Follower timings exclude forwarding,
networking, consensus and durable storage.

### Reproduce the cached prefix comparison

Use Linux with Rust 1.101.0 and the signed fixtures from the
[fixed worker comparison](#routing-and-planning-at-fixed-worker-counts).
Build each revision and copy the pipeline test executable to a separate
path before switching revisions. Set `BASE` and `TEST` to those paths
in the order above and `LOADS` to the fixture directory.

```sh
cargo test --release --locked --lib -p axion-pipeline --features pq,exact-repair --no-run

BENCH=crates/axion-pipeline/bench
export ENGINE=1 ROAD=500 PROFILES=0,50,100 PASSES=2
export AXION_FOLLOW_BULK=1 AXION_FOLLOW_ORACLE=1
export AXION_FOLLOW_ENGINE_TIME=1 AXION_FOLLOW_CPU_TIME=1 AXION_FOLLOW_OVERLAP_TIME=1 AXION_FOLLOW_POOL_TIME=1
export RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=8 AXION_SEAL_THREADS=8
export AXION_FOLLOW_BENCH=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8 transfer-hub flow-zipf)
export AXION_FOLLOW_BENCH=${AXION_FOLLOW_BENCH%,}
python3 -B "$BENCH/paired.py" "$BASE" "$TEST" prefix-fwd --samples
export AXION_FOLLOW_BENCH=$(python3 -c "import os;print(','.join(reversed(os.environ['AXION_FOLLOW_BENCH'].split(','))))")
python3 -B "$BENCH/paired.py" "$TEST" "$BASE" prefix-rev --samples
```

Combine the two `samples.csv` files, swapping the binary labels back
for reverse runs. In the published CSV, `base` always denotes the
instrumented baseline, `test` the new decoder and `first` the binary
that ran first. All durations are in nanoseconds.

For the repeat, keep the same timer settings and run the four-process
driver on the six token workloads.

```sh
export AXION_FOLLOW_BENCH=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8)
export AXION_FOLLOW_BENCH=${AXION_FOLLOW_BENCH%,}
python3 -B "$BENCH/pool_controls.py" "$BASE" prefix-copies --candidate-binary "$TEST" --cache-pct 100
```

The second CSV is the driver's `prefix-copies/samples.csv` unchanged.

## Resident account rows and follower scheduling

### Where the previous replay lost time

The [earlier replay](../../axion-blockstm/README.md#sender-rows-and-private-call-logs)
took 14.93 ms longer on average per 20,000 transfers. Joining the
[handoff counters](erc20-row-log-handoffs.csv) to the
[original samples](erc20-row-log-follower.csv) by run, direction,
workload, repetition and copy gives the following breakdown. All wall,
engine, plan, seal and apply times in the original logs agreed with the
published samples. Both columns average 192 replays.

| Mean elapsed ms | Before | With sender rows and log hints | Difference |
| --- | ---: | ---: | ---: |
| Initial decode and later empty-queue waits | 3.53 | 3.42 | −0.11 |
| Planning outside the engine | 121.01 | 127.53 | +6.52 |
| Engine | 131.18 | 135.02 | +3.84 |
| Parent seal finishing after the child plan | 6.03 | 6.56 | +0.53 |
| Apply | 30.64 | 33.84 | +3.20 |
| Remaining elapsed time | 7.76 | 8.71 | +0.95 |
| Total | 300.14 | 315.07 | +14.93 |

These runs have no weighted participation dependency. We subtract
engine time from planning and count only the positive lag of the
parent seal on overlapping roads. The remainder includes standalone
seals, admission work after the join and publication. Adding total
sealing or decoding time would count overlapping work twice. The
child was already available at 7,471 of 7,488 opportunities in the
new build. The consumer blocked for a missing road only 12 times.

### Changing only the number of sealers

The [sealing trial](follower-seal-width.csv) used `3734817` for both
arms. The second arm reduced sealing workers from eight to two.
Execution and recovery kept nine and eight workers. This leaves the
execution engine's transaction grouping alone.

| Stage | Eight workers, mean ms | Two workers, mean ms | Median throughput change | Faster with two |
| --- | ---: | ---: | ---: | ---: |
| Planning outside the engine | 50.71 | 41.97 | +19.65% | 46/48 |
| Engine | 51.73 | 55.00 | −9.17% | 8/48 |
| All planning | 102.43 | 96.97 | +2.29% | 28/48 |
| Sealing | 31.58 | 51.63 | −39.08% | 0/48 |
| Whole follower | 118.08 | 113.17 | +0.72% | 26/48 |

Median process CPU fell 7.74%, with savings in 45 comparisons.
Sealing CPU fell in all 48. The smaller pool took longer to seal
and the engine ran slower in both launch directions. These results
do not justify changing the default pool sizes.

### Account lookups at the original pool sizes

A separate diagnostic build timed ordering on 24 fully cached ERC-20
replays. In a median replay, collecting parent nonces and transaction
metadata took 22.07 ms. Ranking took 2.39 ms, rearranging transactions
2.23 ms and building the pending parent index 2.70 ms. Those probes
were removed before the comparisons below.

The new [resident account layout](../../axion-flat-state/README.md#resident-account-lookups)
targets the reads in ordering and the writes in apply. It also
changes the cost of enumerating a layer during a save. The follower
harness omits disk recording, so we measured that separately.

An [initial version](follower-accounts-trial.csv) sorted references
to all written rows within a shard on save. Over 48 comparisons it
gave +20.37% at apply and −0.59% on the follower, with 24 follower
wins. The [final comparison](follower-account-rows.csv) uses the
version that sorts only account references and merges the other
rows in key order. Both versions use the same point lookup path.
Save traversal is outside these replays.

The final build ran twice against `3734817`. The table combines the
two launches. Planning outside the engine is plan time less engine
time. All percentages except CPU savings are throughput changes.
Wins count the comparisons with higher follower throughput.

| Workload | Other planning | Engine | Apply | Process CPU saved | Execution CPU saved | Follower | Follower pooled | Wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All | +1.23% | −2.97% | +11.26% | +1.08% | +1.69% | +1.03% | −2.77% | 49/96 |
| blend-erc20 | +3.65% | −4.56% | +19.08% | +5.14% | +6.16% | +3.23% | +13.38% | 8/16 |
| multi-held | −3.52% | −9.83% | +4.43% | +0.24% | +1.10% | −4.96% | −10.60% | 7/16 |
| multi-2 | +20.20% | +12.84% | +28.77% | +2.73% | +3.96% | +21.28% | +27.74% | 11/16 |
| multi-8 | −2.30% | −8.01% | +6.57% | −0.42% | +1.14% | −4.02% | −23.27% | 5/16 |
| multi-16 | −0.31% | −1.74% | +9.93% | +1.22% | +2.93% | +1.63% | −9.20% | 8/16 |
| skew-8 | +2.02% | −0.60% | +12.73% | +2.21% | +2.95% | +3.88% | −19.83% | 10/16 |

Apply throughput increased in 68 of 96 comparisons. Its medians were
+19.96% and +6.98% in the two launches. Omitting each workload in turn
gave combined medians of +9.41% to +15.47%. Engine throughput fell in
both launches, by 1.73% and 4.91% at the median.

Follower throughput was less consistent. The first launch gave +4.52%
and the repeat −0.72%. Omitting each workload in turn gave medians
from −0.98% to +3.69%. The pooled rate fell from 99,578 to 96,821
transfers per second. Process CPU rose 4.52% when pooled, despite
the small median saving. In one `skew-8` comparison the two candidate
copies took 762 ms and 131 ms, with 3,030 ms and 561 ms of process
CPU respectively. Both samples are included. Across the comparison,
the median absolute wall-time difference between copies divided by
their mean was 19.62% for the reference and 18.44% for the candidate.

The strongest result is faster apply. The experiment does not
establish an overall follower gain. All tests ran on a shared
nine-CPU Linux host. Compare arms within a trial. Reference run
times varied substantially between trials.

### Isolated signed roads

The [2,400 paired measurements](resident-account-roads.csv)
cover 400 distinct 500-transaction roads with three passes in each
direction. The benchmark plans each road against the applied state
before sealing and applying it. For each road compute the median
throughput ratio with the old build running first and the median with
the candidate running first. Combine those two ratios by geometric
mean. The table gives medians across roads. A road wins if its combined
whole-road ratio exceeds one. Pooled throughput uses all elapsed times.

| Workload | Before engine | Engine | After engine | Apply | Whole road | Pooled road | Road wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ERC-20 | +17.30% | +1.40% | +3.00% | +18.38% | +1.82% | +5.31% | 136/240 |
| Controls | +13.83% | +3.99% | +4.26% | +25.26% | +2.26% | +13.88% | 96/160 |
| blend-erc20 | +21.87% | +4.77% | +7.04% | +15.72% | +4.19% | +17.25% | 27/40 |
| multi-held | +17.82% | +1.72% | −0.95% | +11.07% | −0.06% | −2.35% | 20/40 |
| multi-2 | +16.15% | +0.88% | +0.06% | +16.61% | +1.66% | +4.57% | 23/40 |
| multi-8 | +17.12% | −1.56% | −0.65% | +20.56% | +0.54% | −0.42% | 23/40 |
| multi-16 | +14.14% | +5.85% | +7.31% | +24.05% | +2.73% | +12.10% | 25/40 |
| skew-8 | +15.95% | −0.48% | +6.17% | +22.66% | −1.06% | +3.77% | 18/40 |
| transfer | +16.79% | +4.73% | +2.71% | +44.15% | +2.23% | +4.02% | 26/40 |
| transfer-hub | +11.04% | +0.37% | +2.19% | +44.65% | +0.64% | +10.65% | 22/40 |
| clob | +14.05% | +3.99% | +6.54% | +9.68% | +5.73% | +4.96% | 26/40 |
| flow-zipf | +12.88% | +2.61% | +6.17% | +2.75% | +1.34% | +29.78% | 22/40 |

On ERC-20 the candidate was faster before entering the engine on
212 of 240 roads and at apply on 209. On the other workloads these
counts were 136 and 134 of 160. The improvements held across all ten
workloads at the median for each of those two stages. The engine
itself changed less. Before balancing launch order, median engine
throughput across all workloads was −5.67% when the reference ran
first and +6.75% when the candidate ran first. All paired runs
agreed on counts and gas. Neither build discarded or retried calls.

The launch effect is especially large before the VM. Across ERC-20
roads the median of each road's three ratios was −3.12% with the
reference first and +40.25% with the candidate first. Only 92 roads
won in both orders. At apply the corresponding medians were +5.16%
and +31.35%, with 129 roads winning in both. The balanced figures
estimate a typical ratio across orders. They do not predict the
change on every batch.

### Correctness checks

Separate differential runs checked 612,000 signed inputs across
1,224 paired roads. Both builds agreed with sequential execution on
transaction outcomes. They matched each other on counts, gas and the
application, legacy, state, BUD and receipt hashes. This includes
556,000 inputs on the default engine and 56,000 on mode 51. The two
runs of the final layout, the initial trial and the sealing experiment
also checked the same sequential references on each of their 768
follower replays.

The FlatState tests compare original and borrowed keys, prefix scans
through a frozen layer and the order of writes within a shard. The
storage test saves account updates and deletions alongside storage
changes, compares the tip and shard files byte for byte between both
writers, then reopens the store and checks the account state.

### Reproducing the account and sealing comparisons

Use the [signed ERC-20 fixtures and binaries](../../axion-blockstm/README.md#reproducing-the-shorter-openings-comparison).
Build the reference at `3734817` and the candidate at `4d6f4b7`.
The sealing comparison runs the reference binary twice per setting.
For the layout comparison the two builds run at identical widths.
Set `OLD` and `NEW` to the release pipeline test executables. Use
a fresh output directory for each command.

```sh
lab=crates/axion-pipeline/bench
export AXION_FOLLOW_OVERLAP_TIME=1 AXION_FOLLOW_POOL_TIME=1
export AXION_FOLLOW_BENCH=$(printf "$LOADS/%s," blend-erc20 multi-held multi-2 multi-8 multi-16 skew-8)
export AXION_FOLLOW_BENCH=${AXION_FOLLOW_BENCH%,}
python3 -B "$lab/pool_controls.py" "$OLD" seal-pair --seal-only 2
for launch in 1 2; do
  python3 -B "$lab/pool_controls.py" "$OLD" "rows-$launch" --candidate-binary "$NEW"
done
```

All replays use a full sender cache, 40 roads of 500 transfers,
and the regular engine. Four processes run one at a time, two per
arm. Their positions and immediate predecessors rotate over four
passes. Fixture and process order then reverse. Within a comparison
sum both copies of each build for each timer. Throughput change
uses reference time divided by candidate time minus one. CPU savings
use one minus candidate CPU divided by reference CPU. Report the
median of the paired values. Pooled throughput sums times before
taking the ratio. Worker CPU and runnable delays sum across threads
and may exceed elapsed time.

For isolated timings use the same frontier commands with the ten
fixtures in the table above. Run three passes in each direction
and swap the two binaries and fixture order on the reverse run.
Use `FOLLOW_PLAN=1`, nine execution workers and engine 1. Cross-check
the sequential outputs separately with `CHECK_OUTPUT=1`.

## When the parent seal runs alongside the VM

Finishing the parent seal before starting the child plan made the VM
faster but slowed the follower in both launch directions. Moving from
eight sealers to two saved CPU but kept sealing active much further
into the next VM call. Both experiments leave the normal pipeline
and pool settings in place.

| Paired experiment | VM time overlapping sealing | VM throughput | Process CPU saved | Follower | Pooled follower | Follower wins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Eight to two sealers](follower-seal-overlap.csv) | 20.32% to 51.97% | −11.45% | +7.85% | −1.49% | +0.59% | 19/48 |
| [Concurrent to seal first](follower-seal-first.csv) | 29.93% to 0% | +7.82% | +2.59% | −10.51% | −8.32% | 14/48 |

The test records the start and end of `seal_inner` on the worker
and intersects these intervals with calls to the engine. The share
is the sum of the intersections divided by total engine time. It
measures elapsed time, including preemption. It excludes time queued
before sealing, and does not measure how many cores were busy.
The decode and seal intervals can overlap each other.

With two sealers the mean seal took 60.45 ms per 20,000 transfers,
up from 40.62 ms. Mean overlap rose from 12.72 to 36.26 ms. Median
sealing CPU fell 27.34%, execution CPU fell just 0.11% and execution
workers spent 19.19% longer runnable but waiting. The VM lost 7.49%
and 14.22% in the two directions. Faster planning outside the VM
(+15.19%) offset much of that loss.

The second experiment kept eight sealers and waited for the parent
seal before planning the child against the same pending view. Decoding
and admission could still run independently. The harness rejected any
nonzero engine/seal overlap in that arm. VM throughput rose 8.11% and
6.57% in the two directions, while the follower lost 10.51% and 10.46%.
Time waiting **before** planning is in follower wall time. The
`wait_seal` counter only measures sealing left over **after** planning.
These controls use ordinary roads without weighted participation.

### Reproducing the seal controls

Use the [same six fixtures and paired method](#reproducing-the-account-and-sealing-comparisons)
with the release pipeline test executable at `24a05f1`. The width run
was built before adding the disabled seal-first switch. Each experiment
uses one binary for both arms. Host load changed between experiments,
so compare each setting only with its own concurrent baseline. In all
384 replays the per-road sequential reference agreed on gas and hashes.

```sh
export AXION_FOLLOW_OVERLAP_TIME=1 AXION_FOLLOW_POOL_TIME=1 AXION_FOLLOW_SEAL_TIME=1
lab=crates/axion-pipeline/bench
python3 -B "$lab/pool_controls.py" "$OLD" seal-widths --seal-only 2
python3 -B "$lab/pool_controls.py" "$OLD" seal-first --seal-first
```

Outside the pool driver, enable `AXION_FOLLOW_ENGINE_TIME=1` with
`AXION_FOLLOW_SEAL_TIME=1`. The timers and serial switch in the
sealer require the `axion-giga/test-support` feature, enabled by the
pipeline's test dependency.
