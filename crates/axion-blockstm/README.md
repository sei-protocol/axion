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
