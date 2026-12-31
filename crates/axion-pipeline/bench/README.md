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
consume a hit once. Delayed acknowledgements, evictions, duplicates and
traffic first seen on another node can all reduce reuse.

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
