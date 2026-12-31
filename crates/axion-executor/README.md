# Planning after execution

Axion can construct receipts and prepare state changes concurrently once
the engine and end-of-block hooks have finished. The time until both
tasks finish matters more than the sum of their individual durations.
The measurements below use batches of 500 transactions, called roads.
The host exposed nine logical CPUs. We used eight execution workers.

## What changed

The fee scan keeps each executed input position and its cumulative gas,
and collects refusals in input order. Refused calls still consume no gas
and have no receipt. Charged reverts still count. Indexed parallel
collection gives receipts dense indices and preserves the price used in
the checked tip sum. Cut positions are remapped after this step as before.

Once the hooks finish, the executor takes the logs from each result.
It can reuse topic and payload buffers without retaining a second copy
in the discarded engine output. Each receipt starts with an empty Bloom
filter. A worker caches the hash of one emitter and up to 16 topics
within a chunk of receipts. Only an exact match on the complete address
or topic permits reuse. A collision simply replaces the entry. Every
log still contributes its emitter and each topic through Alloy's Bloom
implementation.

Rayon starts the state diff on the calling worker and makes receipts
available to other workers. In a separate timing probe on the reference,
state staging finished later on 162 of 200 roads. After the first
receipt changes it finished later on 193 of 200. Starting the diff first
lowered median post-engine time a further 3.1% over 400 paired roads.
A separate experiment reserving account buffers and increasing storage
chunks from 32 to 128 changed the median by +0.3%. We dropped it.

## Allocation and timing probes

A diagnostic build counted allocation and reallocation requests in
separate receipt and state-diff intervals on 200 roads of 500 calls.
Each interval kept its internal parallel work. The probe ran the two
intervals serially to attribute process-wide counts. It summed the
requested layout size, including the new size on reallocation.
Peak memory and resident bytes require separate measurements.
Background work can contribute a few requests. Each cell below is the
median per road. The byte columns use decimal kB.

| Workload | Receipt requests before | After | Receipt kB before | After | State requests after | State kB after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 2,361 | 502 | 552 | 287 | 14,331 | 1,642 |
| `flow-tail` | 2,373 | 502 | 555 | 287 | 14,364 | 1,651 |
| `erc20-disjoint` | 1,502 | 502 | 320 | 256 | 7,358 | 858 |
| `clob-8` | 2,332 | 502 | 547 | 286 | 8,383 | 1,031 |
| `transfer-one` | 1,502 | 502 | 320 | 256 | 5,891 | 673 |

Total receipt requests fell from 401,837 to 100,405 (−75.0%) and
requested bytes fell from 91.56 MB to 54.85 MB (−40.1%). Collecting
directly from an owned log vector had retained capacity for four events
on single-log calls in this build. Sizing the outer vector to its
actual length reduced the requested bytes on those workloads from
364 to 256 kB per road. In a separate 200-pair comparison, that sizing
change alone added 2.3% to median post-engine time and left median
wall time flat.

State staging still requested 232.60 MB across the same roads.
In a separate diagnostic run with normal overlap, it finished last on
181 of 200 candidate roads. The combined fee scan, change merges and
end-block hooks took about 10–20 microseconds per road at the median.
The timings below use release builds without either diagnostic probe.

The [next comparison](../axion-flat-state/README.md#compact-follower-staging)
measures how much of that staging cost the follower can avoid by
borrowing logical writes from pending rows.

## Paired timings on `b99fcad`

Each stage pair compares the same road against `48a7912`. Post-engine time
starts at the engine return and ends when planning finishes. Wall time
runs from decoding through application. The percentages are median paired
changes in elapsed time. Negative values mean less time.

| Workload | Pairs | Post-engine | Wins | Whole road | Wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 160 | −16.0% | 128 | −0.8% | 85 |
| `flow-tail` | 160 | −19.6% | 131 | −2.9% | 91 |
| `erc20-disjoint` | 160 | −13.4% | 115 | −0.2% | 81 |
| `clob-8` | 160 | −19.7% | 132 | −5.2% | 113 |
| `transfer-one` | 160 | −16.3% | 113 | −2.6% | 93 |
| All | 800 | −17.5% | 619 | −2.9% | 463 |

Total post-engine time fell from 0.926 to 0.718 seconds. Whole-road
time fell from 10.313 to 10.010 seconds. Matching each road and pass
with the run in the opposite launch order, then taking the geometric
mean of the two candidate-to-reference ratios, gave 332 post-engine
wins in 400 groups and a median change of −17.6%. The same calculation
for whole roads gave 233 wins and a median change of −2.5%.

### Additional workloads

| Workload | Pairs | Post-engine | Wins | Whole road | Wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| `flow-holdout` | 64 | −19.9% | 50 | +0.8% | 28 |
| `flow-cross` | 80 | −20.8% | 69 | −4.7% | 52 |
| `erc20-shared` | 80 | −20.3% | 56 | +0.9% | 38 |
| `clob-shared` | 80 | −27.5% | 66 | −3.0% | 50 |
| `clob` | 80 | −18.1% | 63 | −2.9% | 53 |
| `transfer` | 80 | −6.9% | 54 | +1.1% | 38 |
| All | 464 | −19.7% | 358 | −2.1% | 259 |

The post-engine median fell on all six controls. The effect on
whole roads was mixed, with total wall time almost flat at 6.690
seconds before and 6.675 seconds after.

### Fully cached follower

Here each pair covers 40 consecutive roads with all senders cached. Other
planning is the full plan interval minus the engine call. It includes work
both before and after the engine. Wall time includes concurrent recovery,
sealing and application. The test uses mimalloc and omits network delays,
consensus and durable storage.

| Workload | Pairs | Other planning | Engine | Wall | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 16 | −7.0% | +0.9% | −3.9% | 12 |
| `flow-tail` | 16 | −10.2% | −5.7% | −3.8% | 10 |
| `erc20-disjoint` | 16 | −15.9% | −1.4% | −10.8% | 9 |
| `clob-8` | 16 | −5.3% | −1.3% | −1.0% | 10 |
| `transfer-one` | 16 | −6.3% | +3.2% | −2.0% | 9 |
| All | 80 | −8.8% | −0.7% | −3.4% | 50 |

Total follower time fell from 23.889 to 23.081 seconds. Planning outside
the engine fell from 8.335 to 7.583 seconds. These timings overlap with
sealing and recovery. The median wall change was −4.1% in one launch order
and −1.3% in the other. Combining the two orders as above gave −2.5%. The
engine implementation was unchanged. All 3,120 successor roads per build
were ready before sealing, with zero decode stalls.

These are local measurements. The disjoint ERC-20 median was sensitive
to order (−14.0% and +1.7%), and total elapsed time on eight books
rose 0.3% despite the slightly lower median. Each fixture has only
16 pairs. The pooled result is more informative than individual
rankings.

### Cold sender recovery

Each build performed 800,000 sender recoveries across 40 replays.

| Workload | Pairs | Other planning | Engine | Wall | Wall wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| `flow-zipf` | 8 | −1.2% | −12.3% | −5.1% | 4 |
| `flow-tail` | 8 | −14.7% | −9.5% | −4.3% | 5 |
| `erc20-disjoint` | 8 | +1.3% | −2.7% | +6.0% | 3 |
| `clob-8` | 8 | −22.5% | +7.7% | −3.5% | 5 |
| `transfer-one` | 8 | −3.1% | −4.8% | −2.5% | 4 |
| All | 40 | −5.2% | −0.1% | −3.4% | 21 |

Total wall time fell from 21.999 to 21.442 seconds. Each build
stalled once waiting for input. The median wall change was +0.4% in
one launch order and −6.9% in the other. Combining the two orders
gave −3.8%. With just 21 wins in 40 pairs, a slower ERC-20 median
and large changes between runs, the cold result is inconclusive.

## Output checks

For each signed road the stage harness checks executed output against
sequential execution, then compares receipt counts, gas and five hashes
across builds. The extra outcome check covered 516,000 transactions
across 26 schedules with the default engine and another 56,000 on
research mode 51.

The receipt commitment omits the Bloom filter, cumulative gas and
receipt index. A disposable check build also ran the old receipt
constructor on the original logs before moving them. It compared every
receipt field, accepted positions, refusal records and total gas.
The regression tests check Alloy's Bloom output on colliding topics and
changing emitters, all three execution outcomes, empty logs, and dense
indices through 65 successful calls interleaved with 65 rejections.

## Reproducing the comparison

Use `48a7912` and `b99fcad` as the old and new builds in the
[paired stage harness](../axion-blockstm/README.md#reproduction).
Use the same signed fixtures, eight workers, arm 1 and roads of 500
transactions. Run each line once and again with both binary order and
fixture order reversed, using fresh output names.

```sh
run_pair receipts 2 flow-zipf flow-tail erc20-disjoint clob-8 transfer-one
run_pair controls 1 flow-holdout flow-cross erc20-shared clob-shared clob transfer
```

Restore the build labels before pooling. For each phase report the
median of `100 * (candidate / reference - 1)` across matched pairs.
Use `CHECK_OUTPUT=1` in a separate pass over the 26 schedules in the
[queue comparison](../axion-blockstm/README.md#replaying-short-and-skewed-queues).
Also run arm 51 on the mixed holdout, Zipf and short queues.

Use the [mimalloc test setup](../axion-flat-state/README.md#reproduce)
and the [follower driver](../axion-pipeline/bench/README.md#time-inside-the-engine)
with the five primary fixtures, eight workers in each pool,
`AXION_FOLLOW_ENGINE_TIME=1 ENGINE=1 PROFILES=100 ROAD=500 PASSES=8`.
Reverse both binary order and fixture order for a second run.
Use `overlap.read_log` to match fixture, mode, profile and pass in the
two logs from each run. Each pair covers all 20,000 calls on fresh chains.
For cold sender recovery use `PROFILES=0 PASSES=4` in both orders
with the same five fixtures.

To repeat the diagnostic probes, record `Instant` just after
`execute_authorized`, after the fee scan, after the end-block merge,
and at entry and return of the two branches of `rayon::join`.
Compare the return timestamps on each road, leaving the normal join
intact. For the allocation pass, run the receipt closure and then
the materialisation closure, counting calls to mimalloc's allocation,
zeroed allocation and reallocation functions in each interval. Ignore
the initial sequential reference pass. Run each primary fixture once.
Keep probe runs separate from the paired timings.

For the additional receipt comparison, copy the reference revision's
`receipt` and `rejected` helpers under separate names into a check build.
Before taking logs, iterate the final outcomes in order. For each
execution, accumulate gas, record the position and pass the next dense
index and effective price to the old helper. Compare these receipts
and positions and the old refusal list with the new results before
appending authorisation denials. Use this build only for the separate
outcome check.
