# Exact repair experiments

The experimental engines and this replay harness require `exact-repair`.
Block-STM remains the default. The shared decoder, FlatKV and commit
optimisations at the end of this file apply to both engines on this branch.
These local replays exclude networking, consensus and historical chain data.

## Reproduction

The cumulative patch applies to sei-protocol/axion at
`da6d12d19edc616cfb642d20c261c35c81f990b1`. Run from the repository root.
Fixture generation uses an authorized checkout of sei-load at
`d0506ff4477d1f32ac3ad712a10f2eafdb7c75de` with Go 1.27.5. The fixture
script works in a temporary copy and verifies all twenty-eight generated files.
The six signed native fixtures share the same 20,000 funded senders,
gas price and genesis. Each sender signs once. The first three fixtures
use a different recipient for every sender.

| Fixture | Payment in wei | Gas limit | At 500 transactions on `daee46c` | With independent payments |
| --- | ---: | ---: | --- | --- |
| `transfer` | 0 | 200,000 | Parallel STM | Parallel payments |
| `transfer-one` | 1 | 200,000 | Parallel STM | Parallel payments |
| `transfer-tight` | 1 | 21,000 | Sequential | Parallel payments |

The original stock workload still uses `transfer`. Use the one-wei
fixtures to include recipient balance changes and isolate the effect of
the gas limit. The table assumes multiple workers and the default
Block-STM thresholds. See the [paired follower measurements](../../../axion-pipeline/bench/README.md#independent-native-transfers).

Three more fixtures test [shared recipients](../../../axion-pipeline/bench/README.md#shared-native-recipients).
Each payment moves one wei. At 21,000 gas, `transfer-hub` pays one
recipient and `transfer-fan` cycles through 16 recipients.
`transfer-hub-wide` pays one recipient at a 200,000 gas limit.

```sh
lab=crates/axion-giga/examples/frontier
export LOADS="$PWD/target/signed-fixtures"
python3 "$lab/reproduce.py" /path/to/sei-load "$LOADS"
cargo test --locked --release -p axion-blockstm -p axion-giga --features pq,exact-repair --lib --test equivalence --test natives --example frontier
bash "$lab/run.sh" target/frontier-results
python3 "$lab/report.py" target/frontier-results/{grid,ablate,algebra,learn,official,mixed,transfer,stock,shift}.csv
```

For a standalone synthetic comparison without sei-load run

```sh
cargo run --locked --release -p axion-giga --features pq,exact-repair --example frontier -- nonlinear,repeat,quartic 2000 2000 8 5 1,2,8,9,10
```

The arguments are fixture names or directories, synthetic transaction count,
road size, Rayon threads, repeats and engine modes. Directory fixtures use
all the supplied transactions. Each pass starts with fresh state and a fresh
learner. A serial reference precedes the timed passes. Engine order rotates
between passes. Run with an otherwise idle machine. A paired speedup is
the reference time divided by the candidate time after summing all roads
in a pass. The report shows the median and range of those ratios.
The stock aggregate sums time for equal transaction counts of transfer,
erc20-transfer and clob in each pass.

The wall clock covers Giga decode, plan and commit. Engine time includes
scheduling, validation, repairs and retries. File I/O, fixture creation,
building genesis and verification after commit are excluded. All runs check
the complete block output, tip, hashes, app data, base fees, removals and
epoch flag. Set `CHECK_OUTPUT=1` for additional comparisons of raw outcomes
including return bytes with serial execution. These extra runs include the
reference in the wall time and must be excluded from performance results.

With `PAIRED=1 FOLLOW_PLAN=1`, the measured lanes use the
[compact follower plan](../../../axion-flat-state/README.md#compact-follower-staging).
The reference keeps owned writes. Public apply expands the compact writes
for an exact comparison. Use the pipeline replay to measure follower
wall time without that expansion.

## Modes

| ID | Behavior |
|---|---|
| 0 | Serial reference |
| 1 | Unmodified Block-STM |
| 2 | Force ordered speculative repair subject to small-road thresholds |
| 3 | Adaptive selection with local learning and related-context priors |
| 4 | Reconstructed cold-probe control with a fitted half-bit channel |
| 5 | Disable transfer between contexts |
| 6 | Hide argument, gas and access-list hints |
| 7 | Rebuild a trace on every candidate conflict |
| 8 | Disable folding products of two nonconstant expressions |
| 9 | Disable algebraic simplification and algebraic correction |
| 10 | Pin calldata to exact bytes in the trace cache |
| 11 | Only use the original straight-line counter recognizer in the new window |
| 12 | Extend mode 3 with pooled first observations from similar programs |

A decision samples up to 32 transactions and uses optional access lists
when present. It can consult a bounded cache of code signatures based on
the first 1,024 opcodes, preserving PUSH widths and ignoring their values.
A family match only affects scheduling. Mode 12 uses the family estimate
on a first visit, then takes local observations into account. All history
is local to the engine instance. A clock, noisy conflict counters and
heuristic costs can change placement. They cannot authorize a repair.
The information measure in modes 3, 5, 6 and 12 estimates information on
the winning engine under a discretized predictive distribution. The rate
reported for mode 4 is a fitted channel rate. These quantities have different
interpretations. Neither is an empirical information guarantee.

## Scope of repair

In the original repair modes, workers use a fixed prefix for up to 2,048
transactions on large roads. The publisher orders all state effects.
Supported direct calls yield a path-specific expression graph. It tracks
the key alias pattern, branch outcomes, memory dependencies, EXP exponent
byte counts and the zero and equality tests for every storage transition.
A reused graph binds the actual caller and arguments. Only a speculative
result on the same path may witness a final stored value. For a polynomial
root with observed value f(u), evaluate f(u) + [f(w) - f(u)] in the EVM
word ring. Independent terms cancel exactly. The compiler bounds degree at
four and terms at twenty, with exact expression evaluation beyond the bound.
Invariant discovery is limited to identities and cancellation in these
expressions. Piecewise reuse means checking the predicates of the recorded
path. It does not synthesize arbitrary control flow across changed branches.

A cache hit is a matching speculative path. Resource or state checks can
still force a retry. Unsupported effects, uncertain reads, changed branches
and failed guards take the VM path. Complete trial output is discarded on
patch failure. Native calls, reverts, authorization and nested calls are
outside the general repair path. Differential tests provide evidence only
for the tested cases.

## Workloads

- Grid names use g-N-H-A. N counts EXP instructions, H is the percentage
  targeting one shared slot and A is the percentage of EXP instructions
  depending on that slot's value. Every input differs. The return exposes
  both independent and affected results. H measures input concentration,
  not the scheduler's realized abort rate. The zero-work and zero-sharing
  controls use only A = 0. The grid has 89 cases at 128 transactions each.
- Nonlinear repeats 128 hash operations and updates one slot with a quadratic.
  Repeat cycles eight argument values. Additive includes an independent
  expensive term in the stored value. Quartic repeats a fourth-degree term.
- Branch selects a path through calldata. Cross uses storage and can change
  path on the corrected prefix. Sparse uses three slots. Pair reads the old
  coordinates before updating both, emitting every pair in a log.
- The separate parallel prefix experiment composes the pair recurrence over
  chunks. The pair fixture checks each output against EVM logs in canonical
  order. The scan is outside the engine and its timing is kernel-only.
- Family changes address, selector and an immediate every 500 transactions.
  Drift changes from shared to private slots on roads 13 through 28 of 40
  and back again while preserving the opcode signature.
- The six modified sei-load workloads cover shared or separate nonzero token
  transfers, one shared order book, two shuffled mixtures and a regime change.
  The three unmodified generator workloads are reported separately.

## Forecasting and terminal effects

Modes 13 through 16 extend the experiment. Mode 13 predicts the cost of
repair, mode 14 forces repair with terminal effects split out, and mode 15
removes the three-transaction diagnostic from mode 13. Mode 12 is the
previous pooled learner. Mode 16 restricts the diagnostic to a dominant
argument group. Mode 17 is a second, unmodified instance of
Block-STM in the interleaved benchmark only.

The distinction that matters for the ordered publisher is whether a
value can influence a later transaction. Mark every storage key, store,
intermediate store predicate, control decision, memory layout check
and variable gas check in the recorded path. Compute their backward
dependency closure, subject to the same exact algebraic simplifications.
A costly chain outside this closure can still feed top-level return bytes
or logs. The caller has already finished and no later transaction can
consume these bytes inside the EVM. The publisher records the checked
writes privately while retaining the inputs for each deferred effect.
Workers use these snapshots to reconstruct outputs before exposing the
road. A failed late check discards the entire speculative road. This
optimization does not apply to a nested call whose result feeds its caller.

For scheduling only, a bounded abstract interpreter samples twelve calls
from different positions. It estimates total work W, work D affected by
storage, work C reaching ordered decisions, and the concentration h of the
most frequent first slot. A simplified per-transaction cost estimate is

    W / p + h C + h (D - C) / p + overhead

for p workers. This is a heuristic. The implementation charges overlapping
work conservatively and accounts for a separate phase for terminal effects.
The first slot can miss a conflict on another key. Neither gas nor estimated
CPU cost can certify a dependency.

Where a static estimate is inconclusive, mode 13 can run a short diagnostic
on a homogeneous prefix. An opening transaction initializes a private view.
Two distinct senders then execute from that view. Validation after publishing
one of them into this private view distinguishes independent calls, repairable
conflicts and failed repairs. The hint expires after eight visits at most.
Contradictory behavior can invalidate it earlier. Diagnostic work is included
in the timing. A failed or unsupported diagnostic leaves scheduling to the
learner. The diagnostic never commits state. In particular three calls can
be unrepresentative of a heterogeneous road.

The extra CSV columns are the three estimated costs (estimate, dependent,
critical), the admission rule, the number of deferred transactions, and
the measured planning time in nanoseconds. Admission 0 uses the policy,
1 retains STM, 2 uses static cost, 3 uses a fresh diagnostic, 4 uses a
cached decision, 5 retains STM for diffuse arguments and 6 records a diagnostic that abstained. The policy
information and regret columns are cleared for overridden decisions.

### Interleaved comparison

Run from the root with LOADS set as above.

```sh
lab=crates/axion-giga/examples/frontier
bash "$lab/feedback.sh" target/feedback-results
python3 -B "$lab/calibrate.py" target/feedback-results
python3 -B "$lab/report.py" target/feedback-results/{split,hash,cold,family,predict,large}.csv
```

PAIRED=1 interleaves separate instances on each road and rotates their
position with a Williams design. Each instance has its own state and its
own history. The harness drains local Rayon work before each sample.
Background drops and OS interference can still affect timings. The
calibration report uses the mean elapsed time of two STM controls per
pass as the reference. Its A/A column reports the first control divided
by the second. Compare the observed variation before interpreting small
gains. The planning fraction includes the diagnostic when one runs.

For a matched cost comparison, g-N-H-A returns the affected result,
l-N-H-A also logs it and f-N-H-A feeds it into the next state transition.
The loghash and statehash fixtures make the corresponding distinction
for a chain of hash operations. In cold runs the learner is empty before
the only road. The blend fixtures mix different senders' private and
shared operations within each road. The five loads each occur eight times
in a deterministic shuffle. The scheduler has no access to the labels.

Mode 16 samples 32 evenly spaced calls. When a diagnostic would be
requested, it requires two thirds of the sample to share a destination
and the first 36 calldata bytes (selector and first ABI word for standard
calls). Otherwise it retains STM. A match is a scheduling hint only.
It can miss a shared contract with argument-dependent keys or group
unrelated operations. The holdout changes the random seed and the five
shares to 5%, 15%, 35%, 60% and 85%. It reuses the same base fixtures.
In the holdout section of the calibration report the candidate is 16
and vs-old compares it to 13. Other sections compare 13 to 12.

## Components within a road

Run the following from the Axion root. Set LOADS and generate the original
fixtures as above. Use the same pinned sei-load checkout for the three new
multiple-market datasets. The script runs both the timing and output checks.

```sh
lab=crates/axion-giga/examples/frontier
python3 -B "$lab/markets.py" /path/to/sei-load "$LOADS"
bash "$lab/components.sh" target/component-results
```

| Mode | Dispatch |
|---|---|
| 18 | Classify hot groups separately and check all reads in order |
| 19 | Use argument groups directly as chains, ignoring bytecode and diagnostics |
| 20 | Reuse the diagnostic for up to seven further visits and validate eligible windows in parallel |
| 21 | Reuse the same diagnostic with ordered validation |

All four modes retain mode 13 when the component planner abstains. The
information-directed learner receives only those fallback observations.
The component planner is a separate heuristic. The optional access list
remains available to the fallback learner.

A 48-call sample screens for repeated and distinct call groups on roads
of 96 to 65,536 transactions. The planner groups by destination and up
to 36 bytes of calldata and keeps at most 16 sufficiently frequent groups.
Registry and authorization-list transactions send the road back to mode 13.
For a representative call in each group, the cost model estimates the work
feeding back into state. Expensive feedback is a candidate for a serial
chain. Two candidate chains merge when the analysis resolves a common
slot at the same address, tracking up to two distinct keys per group.
Unresolved programs can use the three-call diagnostic, with at most eight
new probes in a road. A failed probe leaves its group unassigned.
The cache key includes the code hash, group fingerprint, calldata length
and gas bucket. The cache holds at most 256 placement decisions. A high
retry fraction or a sequential restart clears it.

Long chains get worker capacity first. Individual speculative calls fill
the other queues. An ordered queue can see its own prior tentative versions
as well as lower-index versions from other queues. The slots of trials
marked for repair stay private to each trial until ordered publication.
A road of one merged serial chain takes the sequential engine.

### Publication invariant

After the publisher handles position i, all versions up to i match the
canonical prefix. When it checks position i+1, lookups only see lower
indices. Each accepted installed trial has a matching read set, each
staged trial must pass the existing validation or exact repair checks,
and a miss executes on the current prefix. Rejected trials withdraw their
tentative storage, account and fee effects. Every position still checks
the remaining block gas and interrupted batches.

Mode 20 can check all read sets in parallel after every worker joins, on
a window of installed versions with no pending repairs. The publisher
uses this result only for the unchanged prefix. A new refusal or any
replacement cancels the shortcut for the entire suffix. A missing trial,
a failed check or a read error reverts to ordered validation. The tests
include a large gas request that passes at the initial snapshot and fails
in the middle, followed by smaller calls that depend on the missing write.

### Measurements

The added columns count predicted serial components (chains), transactions
assigned to them (linked), calls selected for staged repair (staged), new
component diagnostics on admitted plans (diagnostics), and reads accepted through the
parallel check, counted per transaction (verified). Action 3 means the
component executor ran. Admission 7 selects the component plan, including
a dispatch to serial after merging.

The signed CLOB fixtures use the same contract, genesis, sender sequence
and gas as the reference fixture. Market numbers are shuffled across two,
four or eight shared books. Each dataset contains 20,000 distinct senders.
These are constructed loads. No measurements use historical network traffic.

Synthetic names follow `c-profile-ops-groups-seed`. The seed permutes the
assignments. The hot profile puts the expensive result back into the next
state. Skew assigns 75% of calls to one chain. Cold uses private slots and
out returns the expensive result without feeding it back into storage.
Mix uses equal counts of shared feedback, private feedback, expensive
terminal work and cheap additive calls. Bridge reuses the hot profile's
signed inputs with code that also changes a hidden common slot.

The report shows the median and range of paired speedups. It selects mode
20 when present and otherwise mode 18. When mode 17 is present the reference
is the mean of the two independent STM timings in each repetition. Otherwise
it uses mode 1 alone. The vs columns compare the named engine's elapsed
time to the candidate's time. A missing comparator prints nan. The pooled
row sums elapsed times within each pass before division. Interleaving
limits position bias but cannot eliminate host load or timing noise.

The report separates publisher retries (pub_retry) from the rerun counter of
Block-STM (stm_redo). Both are divided by the transaction count. The latter
can exceed 100% and excludes the cost of a complete serial restart, which
is included in elapsed time. The diagnostics field covers accepted plans.
Planning time includes diagnostics that did not lead to a plan. The
isolate run compares modes 18, 21 and 20 on the same eight-market roads
to separate reuse from parallel checking. For the incremental effect of
reuse, compare elapsed time of mode 18 directly with mode 21 in that CSV.

## Inferring shared storage from call arguments

All timed code runs in Axion's Rust Giga harness. Go generates signed calls
and genesis files offline. The new experiments use the same pinned sei-load
checkout as above. Run from the Axion root.

```sh
lab=crates/axion-giga/examples/frontier
export LOADS="$PWD/target/signed-fixtures"
python3 -B "$lab/flow.py" /path/to/sei-load "$LOADS"
bash "$lab/inference.sh" target/inference-results
```

A Rust-only smoke test needs no external fixtures.

```sh
PAIRED=1 cargo run --locked --release -p axion-giga --features pq,exact-repair --example frontier -- c-switch-32-4-537,c-joint-32-8-537,c-random-32-4-537 3072 256 8 4 1,22,26,27
```

These modes screen roads of 96 to 65,536 calls to one deployed contract
with repeated argument values or multiple selectors. Unsupported roads
continue through the mode 20 planner and its fallbacks. A candidate rule
uses one or two of the first four ABI words. It may also require the same
selector or exclude zero-valued arguments. A hash collision or a poor fit
can change scheduling. The publisher still checks every tentative version.
The learned rule cannot justify a write, an algebraic correction or a slice.

For each pair i before j in the sample, label an edge if i writes a storage
slot read by j. Common reads alone do not count. Score the predicted
same-key bit by its empirical mutual information with the edge bit. Require
at least four observed edges, a nonconstant label, positive association and
90% sample precision and recall. Pairs share transactions and the sample
is selected. The score is a heuristic, with no generalization guarantee.
Cache a rule for seven more visits by target and code hash, discard the
call values and slot identities, and rebuild groups on the new road.
A wrong guess can still produce speculative retries or serialize free work.

| Mode | Treatment |
|---|---|
| 22 | Fit 20 stratified calls in disposable state. On reuse, check up to two pairs chosen to distinguish competing partitions. Refit on disagreement. |
| 23 | Fit all 20 every time. |
| 24 | Reuse until expiry or eviction after costly retries. Skip the warm check. |
| 25 | Use the same warm call count as 22, taking the earliest sampled calls. |
| 26 | Execute a real prefix in order. Retain its state and outcomes and schedule only the suffix. |
| 27 | As in 22, send samples with zero observed edges directly to Block-STM. |
| 28 | As in 27, seek two exceptions to nearly constant fields in up to 128 more calldata records during a cold fit. Keep the 20-call execution budget. |

Mode 22 assigns half the prior probability to the incumbent and divides
the balance among distinct alternatives. Among pairs with a binary answer,
maximizing predicted disagreement maximizes entropy under this prior.
The second choice conditions on agreement with the first. Both are tested
together. Mode 26 reads 20 actual outcomes on a cold fit for roads up to
2,048 calls and 64 on longer roads where repeated keys may be sparse.
A warm fit starts with 2 to 8 outcomes and extends to the cold budget on
disagreement or an unusable observation. The planner tracks up to 256
projected groups with at least four members and at least one member per
256 transactions. An uninformative prefix uses independent speculative calls
with ordinary validation. A rejection during the prefix restarts serially.
Timing for this mode includes the retained prefix in wall and engine time.
The prefix_ns field counts its execution, fitting and assignment, while
planning_ns counts only the initial screen on this path.

The projection column is a mask with bits 0 to 3 for the four words, bit 4
for matching selectors and bit 5 for excluding zeros. A zero mask denotes
no selected projection. Admission 8 uses the sampled plan, 9 the retained
prefix and 10 the zero-edge bypass. Samples counts disposable calls selected
for measurement, refit marks a fresh fit and disagreement marks a failed
warm check. The collision_mbits column reports a fresh score in millibits.
The paired report divides elapsed time for the reference by candidate time,
after summing roads per pass. Reference 1+17 averages two separate STM
lanes. The phase experiment uses 22 as its reference. The vs22 column
uses 22 when present and reports nan otherwise. Counts sum over all repetitions. Replaying a signed input
four times does not provide four independent draws of transactions.

The first, second, joint, switch and random profiles all run one contract
and selector with fresh labels each 256 calls. Storage follows the first
word, the second, a pair, a changing choice, or a unique value respectively.
The switch profile changes from the second word to the first in the middle
third and back in the final third. The two signed order flows use the
unchanged CLOBv1 bytecode with place and placeNext sharing books. Each has
20,000 distinct senders. Flow-cross uses four books. Flow-shift changes
the number of shared books every eight roads through 1, 4, 8, 4 and 1,
with respectively 100, 180, 36, 260 and 20 private calls in each 500.
The long experiment combines 17 sets of 256 calls with disjoint labels
into a single road. The 68 chains must survive the cut ordering and span
multiple 2,048-call windows. The confirm experiment pairs only the retained
prefix with STM on the signed order flows. These are constructed inputs.
The tests exercise neither historical network traffic nor node consensus.

## Checking dependencies across lanes

The next four modes use mode 26 for screening, prefix training and scheduling.
Changes to speculative memory apply only when the prefix path is active.
The original Block-STM scheduler and the default feature selection stay in place.

| Mode | Additional work or shortcut |
|---|---|
| 29 | Fill disjoint trial slots directly. Build the reverse write index only on withdrawal. |
| 30 | Use summaries of actual writes to detect reads local to a lane. |
| 31 | Raise the speculative window limit from 2,048 to 8,192 calls. |
| 32 | Keep independent sender updates outside the version map when the entire suffix fits one window. |

### Why these checks suffice

A fresh installation publishes every account, storage, reset and fee effect.
No scheduler estimates or previous versions at that transaction index exist.
The per-transaction index of written keys is needed only to withdraw a version.
On the first replacement of an installed trial, the publisher reconstructs the
index for the remaining window from all shards, after the workers have joined.
The usual replacement procedure can then remove stale writes. Fees retain
their ordinary per-transaction entries throughout.

A lane executes in increasing transaction order. At a read, its own earlier
writes and the prefix preceding the window are visible. A new lower-index
version can therefore come only from another lane. Each lane marks one of
16,384 bits per actual write. For bit b let U denote the OR across lanes,
D the bits present in two or more lanes, and L the reading lane's bits.
A foreign write is possible only if b belongs to (U minus L) union D.
A hash collision can add a check, never suppress a necessary one. Any storage
reset forces full validation for storage reads. Coinbase reads, live registry
slot checks and unresolved membership use the ordinary validator. The
registry-unwritten observation is checked against the earliest registry write.
A missing trial, an error or disagreement cancels the collective proof.
Even a successful proof is usable only up to the first changed result.

Mode 32 additionally requires distinct eligible senders in the suffix.
Every transaction must read accounts only at its sender and the common
destination. Its only account update must be to its own sender, apart from
the normal fee credit. No detached sender may be the destination or coinbase.
Storage remains versioned. These tests are on the actual executions. A
transaction that accessed a deferred sender anywhere on its executed path
would violate the read condition. Any divergence in an earlier storage read
must still pass the ordinary validation or the lane check above. The first
divergent operation therefore cannot depend on an omitted sender update.
An incomplete window, a refusal, insufficient remaining gas or an unexpected
account access restores all detached versions before ordinary publication.
A failed storage proof also restores the versions. A successful suffix merges
the final sender records before code hydration and change-set construction.

### Replaying the experiment

Use the same pinned fixture generator as above. The last generator produces
the four-book control. Skip generation when all four fixtures already exist.

```sh
lab=crates/axion-giga/examples/frontier
export LOADS="$PWD/target/signed-fixtures"
python3 -B "$lab/reproduce.py" /path/to/sei-load "$LOADS"
python3 -B "$lab/flow.py" /path/to/sei-load "$LOADS"
python3 -B "$lab/markets.py" /path/to/sei-load "$LOADS"
bash "$lab/lanes.sh" target/lane-results
```

For a synthetic comparison without external inputs use

```sh
PAIRED=1 cargo run --locked --release -p axion-giga --features pq,exact-repair --example frontier -- c-second-12-4-537,c-joint-12-4-99,c-second-12-4-6341 4352 4352 8 8 1,17,26,32
```

Burst starts with private keys, switches to shared nonlinear chains for
the middle third, then returns to private keys. Blend varies the shared
fraction through 25%, 50%, 75% and 50% every four roads. Both fix the
destination, selector and bytecode, vary the labels, and include a misleading
first argument. The 4,352-call stress test combines 17 groups of 256 inputs
before cut ordering. Some short-lived keys can fall below the planner's
frequency threshold and deliberately exercise re-execution.

The CSV report sums elapsed times within a pass before forming ratios.
Wall includes Giga decode, plan and commit. Engine times the executor.
When both STM arms are present the reference is their arithmetic mean
within that pass. The control column shows the median ratio of their
times. Values far from one indicate timing noise. The low and high columns
give the observed range of paired wall ratios. Pooled rows sum elapsed
times over all named inputs per pass. The vs26 columns use the earlier
retained-prefix scheduler in the same run. Ratios above one favor the
candidate. Counts sum over repetitions. The certified column counts
full checks skipped during successful prevalidation, even if a later
refusal invalidated the shortcut. Detached counts sender updates carried
to the final merge and restores counts reverse-index reconstructions.
The separate raw checks add a sequential execution and never supply timings.

## Choosing a strategy and learning from sparse samples

Modes 33 through 35 use the existing retained prefix. The decision runs once,
before suffix execution, and has no access to the workload name, other
engines, future results or elapsed times. If prefix screening declines a
road, the earlier component and repair paths remain available.

| Mode | Additional scheduling decision |
|---|---|
| 33 | Use 32 for a learned partition with 2,049 to 8,192 remaining calls, or when one retained label covers at least seven eighths of the road and at least 64 calls remain. Use 26 otherwise. |
| 34 | Apply the same decision after trying the sparse inference rule below when the ordinary fit abstains. |
| 35 | Try to shorten the cold prefix when only one single-word candidate predicts fewer than four edges. |

The wide case removes a window boundary. The concentration test estimates
how many reads might pass the lane check because most writes belong to
one lane. Both thresholds are heuristics. Neither controls validation.
The CSV records the selected strategy in `route` (zero outside this path),
the maximum retained group size in `largest` and a new fit by elimination
in `sparse`. A warm reuse of a sparse fit does not increment that counter.

### Using missing edges

Let E be the observed set of pairs (i,j) with i earlier than j, where i
writes a slot that j reads. Let P(k) be the pairs with equal values in ABI
word k. When E is empty, the empirical mutual information between the edge
indicator and any projected equality test is zero. But a deterministic
hypothesis E = P(k) is inconsistent with the sample as soon as one of its
predicted pairs is absent. This distinction can matter on a private prefix
followed by repeated keys.

On a full, successful prefix with fewer than four edges, require a common
selector and one written storage slot per call which that call also read.
Check every varying single word among the first four, keeping only masks
for which P(k) = E. Use a mask only if exactly one survives and another
candidate was rejected. The ordinary label frequency screen still applies.
This adds no EVM evaluations. The candidate class can omit the true rule,
and the suffix can switch fields. All tentative reads still require validation.
The differential tests include a suffix that switches to the rejected field.
A sparse fit leaves the ordinary information score at zero.

### Shortening the prefix

For mode 35 consider the short cold screen of 20 calls. If exactly one
varying word k predicts fewer than four edges and at least one other
word varies, calculate the earliest pair on which each alternative
disagrees with k. For each alternative, the second index in that pair
gives the earliest observation that can rule it out, conditional on k.
Take the maximum of these indices plus one using zero-based indices,
with a minimum prefix of four calls. This is the shortest distinguishing
prefix subject to that minimum. The candidate must match every observed
edge and pass the same slot and selector checks. Failure continues the
ordinary fit on the remaining prefix without restarting. Ambiguous
samples and extended screens keep the previous budget.

### Reproduction

After generating the signed fixtures used by `lanes.sh`, run

```sh
bash "$lab/adaptive.sh" target/adaptive-results
```

The held-out schedule interleaves signed calls from flow-cross and
flow-shift in 32 batches of 500 calls, retaining one transaction per
sender index. The sources share accounts and contract code. The generator
verifies the input and output checksums and merges their storage credits.
This holds out the schedule only. The same signed frames appeared in earlier
experiments. There is no live-chain data in this test.

Each timed comparison rotates four engines over four fresh passes.
The first three experiments compare STM, 26, 32 and 33. The sparse
experiments compare STM, 26, 33 and 34. Blend varies the number of shared
keys. Control uses private calls, bursts and changes in the relevant word.
Cold uses one 256-call batch for each of 16 consecutive seeds, with a
fresh model and one quarter of the calls using shared keys. Early compares
STM and modes 33, 34 and 35 on another 16 seeds with the same design.
Separate replays compare raw outcomes as well as committed outputs.

For each pass the report divides the summed reference time by the summed
candidate time. Wall and engine columns are medians, with the wall range
across passes. The reference column names the direct comparator. Similar
arms can differ materially on a noisy host. The order subsets condition on
the choice made by 33 before execution. They are descriptive and share
a single time series. Retry counts sum over all passes.

The secondary summaries for Cold and Early first sum all four repetitions of each
seed separately. They then report the median paired ratio across seeds and
the number of seeds with a ratio above one. The primary table pools each
pass as in the other workloads. Both include the time taken by slow batches.

The share rows regroup the same Blend and Control observations after
timing by the fraction of calls using shared keys and the configured key
count. For Control the fully shared rows include the middle of Burst and
all of Switch. The zero-share rows include Random and the ends of Burst.
These are exploratory subdivisions of the existing samples. Fixture
profiles, configured key counts and traffic phases are available only to
the offline analysis. The last two columns count stock re-executions and
fallbacks over the same batches.

## Routing by projected contention

Modes 36 through 39 add a decision before the first EVM call on a
screened road. The compiled default and the ordinary Block-STM entry
point use no predictor. These modes are selectable through the existing
`exact-repair` experiment.

Let a projected label g occur n_g times in n calls. Compute

```math
D = \frac{1}{n}\sum_g n_g(n_g-1).
```

D is the mean number of other calls with the same projected label.
Each unordered pair has a unique earlier call. Thus D/2 is exactly the
mean number of earlier calls sharing the label, counting unassigned calls
as zero. This quantity depends on the entire distribution of multiplicities.
It estimates the potential for conflict. Real aborts depend on reads,
writes, worker progress and value changes.

For a short screen with one selector, try a still-valid projection from
the local model. On a cold visit, consider the unique low-support word
from the distinguishing-prefix rule. Abstain on ambiguity. For w workers
clamped to the interval from 1 to 64, test D/2 < w - 1. This crossover
was chosen heuristically from earlier replays and has no optimality
guarantee. Cold predictions may be wrong. Multi-selector batches and
batches above 2,048 calls retain the existing prefix strategy. When the
prefix screen declines a batch entirely, component scheduling and the
existing repair policy remain available, including the guarded program
slices and algebraic kernels.

| Mode | Below the crossover | Other available projections |
|---|---|---|
| 36 | Use ordinary STM | Train on a retained prefix and schedule lanes |
| 37 | Observe the STM attempt for later batches | Same as 36 |
| 38 | Also prearrange likely dependencies inside STM | Same as 36 |
| 39 | Same as 38 | Also prearrange dense projections inside STM |

The retained path uses the 20-call cold prefix or the 64-call extended
screen. The optional early stop from mode 35 is disabled here. If every
pair in a complete successful training prefix exhibits a write followed
by a read, continue the suffix in order with the existing gas and batch
interruption checks. No assumption of future dependence is needed to
execute that suffix correctly.

### Observing an STM attempt

After the workers join and before STM consumes the runs, inspect at
most 20 existing read sets and write indices. A missing run, unsuccessful
call, excessive footprint or reset discards the sample. This adds no VM
calls. Even a complete sample may describe an attempt later superseded
by a gas correction or fallback. Only the local scheduling model can use
it. A different fitted mask can correct the next decision. If the attempt
fell back or aborts exceeded one eighth of the batch and the model has
no different explanation, force the next visit to refit on the retained
prefix. No history lock is held during the VM work.

### Scheduling a predicted dependency

The standard sender chains and memory estimates are built first.
For consecutive occurrences i < j of a predicted label, offer an
initial handoff from i to j only when i has no handoff and j is ready.
Each accepted edge points forward and consumes one free outgoing and
one free incoming position. The initial directed graph remains a union
of paths, so every path has a ready head. An intervening real sender
dependency can cause an offer to be skipped. The predictor never writes
a location estimate. Execution releases each edge once through the same
mechanism as an initial sender edge. All reads and every re-execution
still use Block-STM validation. A false positive delays work and a missed
edge can cause a retry. Neither one can validate a transaction.

### Running the experiment

With the signed fixtures used by `adaptive.sh`, run

```sh
bash "$lab/routing.sh" target/routing-results
```

Depth and Decoy use the same three categories and differ in a fourth
argument controlling the contract's key expression. Depth changes the
number of repeated calls and keys every two batches. Its calls per shared
key follow 0, 8, 32, 32, 64, 8, 32, 0. Decoy uses the first argument
instead, giving eight persistent groups of 32 calls with fresh labels.
Single concentrates the actual updates in one key per batch. These
fixtures test the hypothesis class without giving the scheduler profile
names or key choices. First comprises 16 independent cold seeds. Retest uses the 16 seeds
from the earlier Early comparison for a matched check against mode 35.
Fresh tests entirely private keys, a change of key expression and mixed traffic.
Repair exercises the automatic slices, algebraic repair and mixed programs.
Orders reuses the previously held-out signed order schedule.

The script rotates four arms through four passes. Each pass starts
with fresh models and genesis. Tables sum elapsed time within each pass
before computing ratios. Where arm 17 is included, each candidate uses
the mean of the two stock times in that pass. The arm 17 row always uses
arm 1 as the reference to reveal timing noise. The low and high columns
give the observed range of wall ratios. Each cold seed win compares the
sum of all four candidate times with the corresponding stock mean.
Raw comparisons run separately. Arm 38 is the same preselected hybrid
in every timed comparison. The pooled comparison sums the wall times
of arm 38 and the stock reference separately across all six experiments
within each pass before taking the ratio. This weights the workload mix
by measured runtime and is specific to this suite.

CSV column `basis` is the input mask, `pairs` the numerator of D and
`projection` the subsequent fit when available. `joined` counts usable
STM footprint samples in calls and `parked` counts accepted predicted
edges. `route` is 1 on the STM bypass, 26 or 32 on the corresponding
lane path and zero on other paths. A complete-chain continuation has
admission 9, one chain and all calls ordered. Reruns and fallbacks are
STM counters. Retries and repairs are reported separately for the ordered
publisher. Timing includes planning, observation, validation, retries
and fallback. These are local signed replays with synthetic traffic.

## Testing a prediction before dispatch

A call may contain a private identifier and a shared market. Observing
that the identifier is unique tells us little about which argument the
contract will use. A wrong prediction in mode 38 can cost a whole batch of
STM retries before the online learner receives any evidence.

Mode 44 challenges the proposed STM route on both new and cached rules.
For a sample of 20 calls, let each candidate rule induce a partition of
the calls. Select a pair that the incumbent separates and that the largest
number of distinct competing partitions join. Assuming agreement, remove
the contradicted alternatives and repeat once. Under the existing
half-mass prior on the incumbent, each such disagreement has probability
at most one half, so maximising this probability maximises the binary
entropy of the predicted answer. This is a query heuristic. Real storage
dependencies need not follow any of those partitions.

Interpret at most four calls to their first SLOAD without reading storage.
The address interpreter stops after 96 instructions and permits at most
two concrete hashes of at most 128 bytes each. A missing input, unknown
key, unsupported path or preceding store can prevent an answer.
If two sampled calls predicted apart open the same slot, cancel the STM
bypass. Only then try to place calls by a matching address partition.
The fit requires equality on all 190 pairs of the first 20 calls and the
usual projection and group support filters. Failure leaves the existing
empirical prefix available. An unchallenged dense batch in mode 44 keeps
its empirical prefix.

All later reads, gas accounting and publication checks still apply.
A common first read might never be written. After static placement, inspect
the sampled trials for a storage read supplied by this batch. If none
exists, force empirical training next time and suppress address guesses
for eight eligible visits. Expensive retries and fallback can also trigger
this cooldown. A read of some other updated slot or a reset can keep a poor
guess alive. The observation can only affect scheduling.

| Mode | Experiment |
| --- | --- |
| 38 | Reference hybrid with projected contention and STM handoffs |
| 40 | Compare longest projected chain to one worker's share |
| 41 | Give long accepted paths priority in mode 39 |
| 42 | Try the opening address fit on eligible prefix routes |
| 43 | Add a challenge before cold STM dispatch to mode 42 |
| 44 | Challenge both cold and cached STM dispatch, and restrict static fits to challenged batches |

Modes 43 and 44 also admit a competing first field when it is the only
repeated varying field. Static fits and challenges require one selector
and a short screen. The default engine is unchanged.

### Replays

From the repository root, the first command works without external files.
Setting LOADS as above adds the signed CLOB control and enables the second
experiment. Use separate output directories.

```sh
lab=crates/axion-giga/examples/frontier
bash "$lab/challenge.sh" target/challenge-results
bash "$lab/span.sh" target/span-results
```

Challenge and Repeat each use 16 fresh sample permutations with both a
misleading private field (Decoy) and an accurate private field (the first
batch of Depth). They use eight and four shared keys respectively.
Guard uses another 16 permutations and eight keys. Flip changes from
two private batches to two shared batches twice per replay. Its argument
distributions stay fixed while a flag changes the key expression. The
order control reuses the 16,000 signed calls of flow-holdout. Broad
repeats the older Switch, Blend, Decoy and Depth schedule with two
stock controls. Transition tests another twelve permutations, four each
with four, eight and sixteen shared keys. Each permutation starts with
two private batches followed by two shared batches. Onset denotes the
first batch after a switch to shared keys, regardless of the chosen route.

Span tests equal projected collision counts at different peak depths.
Level and Peak both have 15.5 earlier peers per call and longest chains
of 32 and 80. Shallow and Spike each have 28 groups and six earlier
peers per call, with longest chains of 16 and 40. Cold starts use one
profile per seed in rotating order. Warm starts keep the model for
eight successive batches of each profile.

Both reports sum elapsed times within each pass, divide reference time
by candidate time and report the median across four passes. A value
above one favours the candidate. A fixture win compares total time over
all four passes. The range is descriptive. All timed committed results
are compared to the sequential replay. Separate CHECK_OUTPUT runs also
compare the per-transaction engine outcomes. CSV fields `veto`,
`address_fit`, `peak` and `priority` count cancelled bypasses, calls in a
successful static fit, the largest projected group and prioritised
edges. On a static fit `disagreement` also flags absent read support.

### Local observations

These are eight-thread Rust Giga replays of constructed signed calls.
The absolute times depend on the host. A pass starts each fixture with
a fresh model. The same calls are repeated across arms and passes.
The baseline is mode 38 unless indicated. The early timing runs were
made during development. The mode 44 rows use the final implementation
with the read-support check and the two-field screen correction.

| Trial | Mode | Wall ratio | Range over passes | Engine ratio |
| --- | ---: | ---: | ---: | ---: |
| Matched collision counts | 40 | 0.992 | 0.891 to 1.071 | 0.932 |
| Matched collision counts | 41 | 0.923 | 0.832 to 0.978 | 0.869 |
| Cold | 42 | 1.084 | 1.009 to 1.156 | 1.074 |
| Fresh cold | 42 | 0.948 | 0.918 to 0.995 | 0.998 |
| Warm | 42 | 1.078 | 1.012 to 1.314 | 1.127 |
| Fresh warm | 42 | 1.086 | 0.797 to 1.155 | 1.065 |
| Challenge, shared | 43 | 1.746 | 1.602 to 2.124 | 2.062 |
| Challenge, private | 43 | 0.814 | 0.795 to 1.113 | 0.855 |
| Repeat, shared | 43 | 1.301 | 0.884 to 1.691 | 1.575 |
| Repeat, private | 43 | 0.930 | 0.851 to 1.326 | 1.063 |
| Guard, shared | 44 | 1.406 | 1.253 to 1.655 | 1.640 |
| Guard, private | 44 | 1.060 | 0.989 to 1.186 | 0.958 |
| Flip, first shared batches | 44 | 1.660 | 1.464 to 2.082 | 2.185 |
| Flip, all batches | 44 | 1.098 | 0.943 to 1.398 | 1.260 |
| Signed order control | 44 | 0.985 | 0.818 to 1.111 | 0.950 |
| Broad, four arms | 44 | 0.962 | 0.935 to 0.979 | 0.942 |
| Transition, first shared batches | 44 | 1.728 | 1.518 to 1.892 | 2.284 |
| Transition, four keys | 44 | 1.129 | 1.017 to 1.391 | 1.247 |
| Transition, eight keys | 44 | 1.174 | 1.031 to 1.435 | 1.267 |
| Transition, sixteen keys | 44 | 1.637 | 1.569 to 2.094 | 2.161 |
| Transition, all batches | 44 | 1.368 | 1.233 to 1.476 | 1.622 |
| Broad, two arms | 44 | 1.084 | 1.003 to 1.215 | 1.137 |

Mode 44 won 15 of 16 shared Guard seeds, with 8,249 STM reruns and 47
fallbacks falling to zero. It won only seven of 16 private seeds. In
Transition it won all twelve schedules by total time, cancelling the
sparse dispatch on all 48 first shared batches including repetitions.
STM reruns fell from 3,573 to zero and lane retries from 3,555 to zero.
The sixteen-key cases also benefit from the screen change. Their third
field is constant, and the previous screen missed the first field.
The improvement there cannot be attributed solely to the disputed pair.

Broad changed routes on four of 192 batches. The mean of the two stock
times divided by the time for mode 44 gave median ratios of 1.414 for
wall time and 1.711 for engine time. The direction relative to mode 38
reversed in a separate two-arm replay with reversed initial order.
The signed order run did not activate the challenge. These results
support a gain on contention changes. They leave the overall gain
across a representative traffic distribution open.

## Short queues and checks after parallel execution

An accurate placement rule can still cause retries. The older scheduler
uses the same frequency cutoff to decide whether there is enough evidence
to use a rule and which calls to place together. It splits pairs and triples
even when the rest of the batch strongly supports the rule. A single stale
read can then cost the whole window its parallel validation result.

Mode 45 separates those decisions. As before, groups of at least
`max(4, ceil(n/256))` calls must cover at least one eighth of the batch.
If all repeated groups fit in 256 labels, keep every group of size two or
more together. Otherwise keep the original cutoff. Private calls remain
free. The lane packer still assigns the longest groups first. Mode 46
uses the same rule and also tries path 32 for short batches with several
sampled selectors and at least one inferred chain.

Mode 47 starts from mode 45. On a cached rule for a short batch with
several sampled selectors, it can start all lanes together. This requires
a supported partition, at most 2,048 calls and a largest group smaller
than seven eighths of the batch rounded up. On path 26 the executor
already has a full write index. After workers join, it checks the first
20 calls against all 190 predicted pair relations. Missing evidence,
a failed window check or a mismatch evicts that hint. The observation
only affects future scheduling. The publisher independently checks
read validity, remaining gas, rejections and batch interruptions.

After seven uses the rule expires and the scheduler takes a full
empirical sample. If every pair in that sample conflicts, the rest of
the batch might still contain other groups. An expired mask can place
that suffix once when it explains every observed edge and yields a
supported partition. A constant sample cannot renew its lifetime.
The next visit requires fresh evidence. A successful ordinary refit
after a mismatch keeps the newly learned rule.

### Reproduce

This cumulative patch includes the opening-key experiments and applies
to `sei-protocol/axion` at `da6d12d19edc616cfb642d20c261c35c81f990b1`.
Use the pinned sei-load revision and Go version from the reproduction
section. Go generates signed fixtures. The measured executor is Rust.

```sh
lab=crates/axion-giga/examples/frontier
export LOADS="$PWD/target/signed-fixtures"
python3 -B "$lab/flow.py" /path/to/sei-load "$LOADS"
python3 -B "$lab/holdout.py" "$LOADS"
python3 -B "$lab/tail_flow.py" /path/to/sei-load "$LOADS"
bash "$lab/tail.sh" target/tail-results
```

The two new schedules use unmodified CLOBv1 bytecode and 20,000
nonce-zero senders each. Tail places 300 orders across eight markets
and the other 200 in 40 pairs and 40 triples every 500 calls. Zipf draws
each market independently with weight 1/rank across 100 markets.
The control reuses the 16,000 signed holdout calls. The synthetic tail
case uses 192 calls on four or eight hot keys and 32 more pairs per
256 calls. Only the signed inputs and initial state reach the executor.

The final comparison rotates modes 44, 45 and 47 through all six orders.
For each pass, sum the times of the same batches for each mode, then
divide the baseline total by the candidate total. The report gives the
median and range of those six ratios, including a direct 45 to 47
comparison. Wall time includes decode, plan and commit. Engine time
includes scheduling and validation. A ratio above one favors the
candidate. Separate CHECK_OUTPUT replays check transaction outcomes.
All timed runs check committed outputs against sequential execution.
The CSV column `joined` includes the number of footprints examined
after lane execution. The `disagreement` column records a failed check.

### Local results

On eight threads, each signed pass replayed the same 56,000 generated
CLOBv1 orders per mode. Four passes included stock Block-STM during
development. Six more included mode 47. The first four combine the
holdout and orders runs by pass number. These are paired speedups,
with values above one favoring the candidate.

| Baseline | Candidate | Passes | Median engine | Median wall | Wall range | Wall wins |
|---|---|---:|---:|---:|---:|---:|
| Stock Block-STM | 45 | 4 | 1.640 | 1.152 | 0.975 to 1.257 | 3 |
| 44 | 45 | 10 | 1.184 | 1.040 | 0.855 to 1.272 | 6 |
| 45 | 47 | 6 | 0.947 | 0.958 | 0.904 to 1.029 | 1 |

Across the ten passes, mode 45 eliminated all 19,742 retries seen in
mode 44. Both ran 9,950 calls in order. Wall time varied considerably.
On the holdout alone, the median wall ratio was 0.903 in the first
four passes and 1.153 in the last six. Mode 47 reduced ordered calls
from 5,970 to 2,070 in those last six passes but usually took longer
than mode 45. These timings apply only to the local replay.

## Private storage and cached partitions

These modes are selected by number in the Rust replay or with
`ExactRepair::with_mode`. The node's `--exact-repair` switch still
constructs mode 2. Block-STM remains the node default.

| Mode | Work attempted on a short batch |
|---|---|
| 48 | Install tentative versions once on eligible mixed-selector batches and defer the reverse index. |
| 49 | Also detach eligible sender accounts, allocate one version for a fresh key, and validate ambiguous reads individually. |
| 50 | Execute the complete suffix of a supported mixed-selector plan in private storage. Keep the usual training prefix. |
| 51 | Reuse a cached mixed-selector partition without serial training when eligible. Track destination reads in the private map. |
| 52 | Also try private storage when the component planner assigns the entire batch to at least two chains with a common destination and selector. |

### Why private execution can commit

The unit of ownership is an actual destination storage slot. A predicted
key only tells the scheduler where to run a call. Each worker visits its
queue in increasing transaction order. It reads a slot from the end of
the published prefix on first access, then forwards its own latest write.
An update to zero is a write. Read-only entries remain in the map,
including reads from reverted calls. Modes 51 and 52 can omit a duplicate
read log entry only for a destination slot already tracked this way.
A read from any other contract, including a history lookup by BLOCKHASH,
still reaches the rejection check.

Let R(i) and W(i) be the slots read and written in lane i. Before
publishing, require W(i) to be disjoint from R(j) and W(j) for all
distinct i and j. Sorting one entry per lane and slot puts equal keys
next to one another. A run of equal keys is allowed only if none is
marked written. Any writer in such a run has at least one equal neighbour.

For a transaction in lane i, assume all earlier transactions match serial
execution. Every observed slot has the same value as in serial order
because another lane cannot have written it. Each sender occurs once
in the suffix and can only change its own account. The destination
account cannot change. Fees add to the coinbase, which the suffix
cannot observe. Account deletion, reset, creation, other account writes
and unsupported reads abort the attempt. Registry writes are excluded,
and transaction authorisation still runs in the VM path. The ordered
gas check uses each actual gas result and the remaining limit at that
position. All calls must have executed. This proves the induction step
and also permits merging just the last value of each written slot.

Only a complete single window of at least 64 calls on revm qualifies.
An unsuccessful attempt leaves the ordered prefix in place and runs the
ordinary publisher on the suffix. `discarded` counts attempted VM calls
on the abandoned lanes, including parallel work that finished before
cancellation. Early cancellation can vary this diagnostic across runs.
It has no effect on the committed output.

On a supported cache hit, mode 51 can start with an empty prefix. It
keeps the seven-use lifetime and the concentration guard from mode 47.
Failure to certify a cached placement evicts that hint, even if ordinary
validation then succeeds with no retries. An expired hint never renews
itself from a constant sample. Mode 52 retains the same mixed-selector
policy. The additional component path requires at most 2,048 zero-value
calls, a common non-native target, at least one argument word per call and
no registry calls or authorisation lists. It still checks all actual
accesses. In particular, different arguments can lead to the same slot.

### Reproduce the private-storage comparisons

Use the signed fixtures from the short-queue experiment and generate the
two-, four- and eight-market controls with the same pinned sei-load checkout.

```sh
lab=crates/axion-giga/examples/frontier
export LOADS="$PWD/target/signed-fixtures"
python3 -B "$lab/markets.py" /path/to/sei-load "$LOADS"
bash "$lab/private.sh" target/private-results
```

The three comparisons each use eight workers, 500 calls per batch and
four passes with balanced engine order. The first two comparisons use
the same 56,000 mixed-selector orders per pass. The third uses 60,000
single-selector orders per pass. Engine 17 is a second independent
instance of stock Block-STM. A reference labelled `1+17` uses their
mean total time in each pass. The report checks batch identity, gas,
receipt success and phase accounting before taking ratios. Each timed
batch must match the complete committed result of the sequential run.
Separate `CHECK_OUTPUT` passes also compare raw outcomes.

`decode_ns`, `plan_ns` and `commit_ns` sum to `wall`. Planning contains
the engine interval. The report subtracts it to show the rest of planning.
The phase columns give arithmetic means per batch. Speedups are medians
of the four ratios of pass totals. A ratio above one favours the candidate.
These are constructed, signed CLOBv1 inputs. No consensus, network,
block propagation or state persistence cost is measured.

### Measured results on signed orders

The first comparison used the recovered implementation before the phase
timers were added. The second compared the cached implementation against
both earlier modes in the same process. Comparisons are paired within
each run. Absolute times varied substantially on the shared machine.

| Mixed-selector run | Reference | Candidate | Median engine | Median wall | Wall range | Wall wins |
|---|---|---|---:|---:|---:|---:|
| First | Stock | 50 | 1.956 | 1.207 | 1.189 to 1.216 | 4/4 |
| First | 45 | 49 | 1.009 | 0.956 | 0.917 to 1.029 | 1/4 |
| First | 45 | 50 | 1.107 | 0.983 | 0.952 to 1.031 | 1/4 |
| Cached | Stock | 51 | 2.048 | 1.334 | 1.258 to 1.386 | 4/4 |
| Cached | 45 | 51 | 1.665 | 1.173 | 1.059 to 1.406 | 4/4 |
| Cached | 50 | 51 | 1.289 | 1.145 | 1.049 to 1.229 | 4/4 |

Mode 51 certified all 448 suffixes with no discarded calls or retries.
It executed 303 calls per pass in the ordered prefix, down from 995 in
mode 50. The median wall ratio against mode 50 was 1.227 on Tail,
1.039 on Zipf and 0.994 on Holdout. Tail accounted for most of the
incremental gain. These fixtures were used during development.

Across the four passes the engine accounted for 26.0% of mode 51's
elapsed time, decoding for 24.4%, the rest of planning for 26.7% and
commit for 22.9%. Improving the engine alone has a smaller effect on
total time now. The separate raw check matched all 56,000 outcomes.

| Single-selector markets | Reference | Candidate | Median engine | Median wall | Wall range | Wall wins |
|---|---|---|---:|---:|---:|---:|
| 2 | Mean stock | 52 | 1.556 | 1.036 | 0.863 to 1.203 | 3/4 |
| 4 | Mean stock | 52 | 1.877 | 1.326 | 1.219 to 1.551 | 4/4 |
| 8 | Mean stock | 52 | 2.143 | 1.281 | 1.077 to 1.492 | 4/4 |
| All | Mean stock | 51 | 1.634 | 1.217 | 1.096 to 1.394 | 4/4 |
| All | Mean stock | 52 | 1.806 | 1.227 | 1.115 to 1.265 | 4/4 |
| All | 51 | 52 | 1.126 | 1.017 | 0.800 to 1.136 | 2/4 |
| All | Stock 1 | Stock 17 | 0.888 | 0.909 | 0.885 to 0.941 | 0/4 |

Mode 52 certified all 480 timed batches with no prefix, retries or
discarded calls. Its separate raw check matched 60,000 outcomes.
The two stock instances ran identical code. Their wall-time ratio
of 0.909 is a warning against interpreting small differences. The
single-selector extension shows no convincing incremental wall-time
gain over mode 51. Even on eight markets the 1.335 median engine
ratio against mode 51 gave only 1.065 on wall time, with two wins.
Mode 51 is the better candidate for a controlled replication. A
live workload would also need to measure the cost of unsuccessful
private attempts, which these six signed schedules did not exercise.

### Further differential checks

With the original token and transfer fixtures from `reproduce.py`,
the following checks take the total to 301,152 raw outcome comparisons,
including both checks in `private.sh`. All matched sequential execution.
There were also 2,752,000 transaction executions in the three timed
comparisons, counting repeated passes and arms. Committed results
matched throughout. The token and synthetic runs below are correctness
checks only. Both modes repaired 3,048 of 3,072 calls on each of
Nonlinear, Quartic and Pair without a retry. The private path was
inactive on those three workloads.

```sh
export PAIRED=1 CHECK_OUTPUT=1
bin=target/release/examples/frontier
out=target/private-results
"$bin" nonlinear,quartic,pair,c-tail-32-8-1234,c-switch-64-8-5491,c-blend-64-8-5491,c-depth-64-8-5491,c-decoy-64-8-5491 3072 256 8 1 51,52 > "$out/other-raw.csv"
"$bin" "$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail" 20000 500 8 1 52 > "$out/mixed-raw-52.csv"
"$bin" "$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/erc20-transfer,$LOADS/transfer" 20000 500 8 1 52 > "$out/controls-raw.csv"
unset CHECK_OUTPUT
```

## Shared execution costs after private execution

The reference is `ffda0dd6b77e1b8562559b6fd2aac9b97f79fc71`. The engine
is held fixed within each comparison. Both builds recover senders from
the signed bytes on every pass. Neither uses the admission cache.

* Decoding uses Alloy's checked recovery with a per-thread buffer capped
  at 4 KiB. Large envelopes use the original path. Consuming the ordered
  decode results lets Rust reuse their allocation when layouts allow.
* The state diff traverses addresses and slots in order and emits logical
  prefixes in order. Only storage resets need to include old slots that
  were not explicitly written. Physical staging can process a strictly
  increasing storage prefix independently when every remaining prefix
  sorts after storage. Duplicate or disordered slots use stable grouping.
  The common disjoint metadata extension appends to the staged rows.
* Sealing computes the legacy digest, receipts and pending lattice delta
  concurrently. Once the legacy digest is known, the cursor and BUD can
  finish independently of the other two. Non-retained BUD payloads share
  a single byte buffer. Proof retention still builds owned budlets.

Two release binaries alternate on each road, reversing order on each
pass. Each process owns its state and checks the full committed output
against its own sequential replay. The driver checks counts, gas and the
app, legacy, state, receipt and BUD hashes between builds. Readiness,
synchronisation, block construction and comparisons are outside the
timed interval. The next worker starts only when its peer is idle.

### Signed replays with eight workers and 500 transactions per road

The mixed order-book run uses mode 51 over holdout, Zipf and tail, four
passes of 56,000 transactions. The control uses stock Block-STM over
native transfers and three ERC-20 schedules, two passes of 80,000.
Ratios divide reference elapsed time by candidate elapsed time. The
paired median uses individual roads. The total includes all samples.
The range uses the ratios of whole passes.

| Workload | Phase | Median pair | Total | Pass range |
| --- | --- | ---: | ---: | ---: |
| Mixed | Decode | 1.019 | 1.020 | 0.955–1.101 |
| Mixed | Engine | 1.010 | 1.037 | 0.931–1.133 |
| Mixed | After engine until plan returns | 1.288 | 1.390 | 1.134–1.631 |
| Mixed | Seal | 1.698 | 1.675 | 1.133–2.038 |
| Mixed | Apply | 1.046 | 1.275 | 0.839–2.073 |
| Mixed | Commit | 1.389 | 1.510 | 1.034–1.974 |
| Mixed | End to end | 1.109 | 1.176 | 1.052–1.363 |
| Transfers | Decode | 1.029 | 1.008 | 0.952–1.065 |
| Transfers | After engine until plan returns | 1.177 | 1.219 | 1.048–1.470 |
| Transfers | Seal | 1.822 | 1.655 | 1.620–1.681 |
| Transfers | Commit | 1.400 | 1.394 | 1.375–1.406 |
| Transfers | End to end | 1.066 | 1.086 | 1.060–1.118 |

Mixed wall time fell from 39.862 to 33.891 seconds, winning 275 of 448
pairs. Transfer wall time fell from 15.524 to 14.300 seconds, winning
183 of 320. All 768 pairs agreed. Commit includes seal and apply.
The post-engine interval includes receipt construction, fees and other
planning alongside materialising and staging writes. These runs cannot
isolate the cost of state materialisation alone. The shared host had
large timing swings even for the unchanged engine. Sealing improved in
each complete pass. Fresh decoding and apply are inconclusive. The
node already overlaps stages and can reuse locally admitted senders, so
these wall times cannot predict a live throughput change.

### Reproduce the comparison

Use the signed fixture directory from the previous sections. Build the
reference with the same timing and synchronisation code in a separate
target directory. Use one engine per invocation.

```sh
set -eu
lab=crates/axion-giga/examples/frontier
ref=$(mktemp -d)
git archive ffda0dd6b77e1b8562559b6fd2aac9b97f79fc71 | tar -x -C "$ref"
cp "$lab.rs" "$ref/$lab.rs"
cp "$lab/paired.rs" "$ref/$lab/paired.rs"
(cd "$ref" && cargo build --locked --release --target-dir target -p axion-giga --features pq,exact-repair --example frontier)
cargo build --locked --release --target-dir target -p axion-giga --features pq,exact-repair --example frontier
bin=target/release/examples/frontier
mixed="$LOADS/flow-holdout,$LOADS/flow-zipf,$LOADS/flow-tail"
controls="$LOADS/transfer,$LOADS/erc20-disjoint,$LOADS/erc20-shared,$LOADS/erc20-transfer"
unset CHECK_OUTPUT RECOVERY_ONLY
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$mixed" 20000 500 8 4 51 > target/mixed-stages.csv
python3 "$lab/stages.py" "$ref/$bin" "$bin" "$controls" 20000 500 8 2 1 > target/stock-stages.csv
python3 "$lab/stages_report.py" target/mixed-stages.csv
python3 "$lab/stages_report.py" target/stock-stages.csv
```

### Diagnostics and validation

In a separate single-worker run, checked recovery consumed 95.14% of
decode time across 168,000 classical transactions (three passes). This
includes encoding the signing input. The existing recovery meter sums
elapsed intervals, which overlap across threads. The diagnostic therefore
requires one worker and checks the number of recoveries. It says nothing
about the fraction of senders already known to a live node.

The untimed raw checks below matched the sequential outcomes for 56,000
mixed transactions plus 24,576 synthetic calls in each build. Mode 51
also made the same route, repair and retry decisions across the timed
mixed pairs. The timings above exclude the extra raw oracle.

```sh
RECOVERY_ONLY=1 "$bin" "$mixed" 20000 500 1 3 > target/recovery.csv
CHECK_OUTPUT=1 python3 "$lab/stages.py" "$ref/$bin" "$bin" "$mixed" 20000 500 8 1 51 > target/mixed-check.csv
other=nonlinear,quartic,pair,c-tail-32-8-1234,c-switch-64-8-5491,c-blend-64-8-5491,c-depth-64-8-5491,c-decoy-64-8-5491
CHECK_OUTPUT=1 python3 "$lab/stages.py" "$ref/$bin" "$bin" "$other" 3072 256 8 1 51 > target/other-check.csv
python3 "$lab/stages.py" "$bin" "$bin" "$mixed" 20000 500 8 2 51 > target/same-stages.csv
python3 "$lab/stages_report.py" target/same-stages.csv
```

The BUD parity test passed with and without Rayon using the Go
`budparity` generator (seed 1, count 500) and the reference apphash
packages at `sei-chain@b14f92339f2087203b23d7cb8dfbfdf21ed1d7c8`.
The fixture contained 500 blocks, 1,839 proof cases and 18 invalid
encodings. This checks BUD byte compatibility only. The block replays
above compare two Axion builds.

Two copies of the final binary on the mixed workloads yielded an A/A
wall ratio of 1.015 at the paired median and 0.964 in total (0.939
and 0.990 by pass). The aggregate A/A ratios for post-engine work,
seal and commit were 1.100, 1.002 and 1.022 respectively. Treat this as a
noise check. The most consistent change is
the reduction in seal time. A live evaluation should record the actual
admission-cache hit rate and time spent waiting for decoded roads.
