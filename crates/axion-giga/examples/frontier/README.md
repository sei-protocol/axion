# Exact repair experiments

The entire executor experiment is behind `exact-repair`. The usual Axion
execution path is unchanged. This is a local replay harness. It does not
exercise networking, consensus or live historical replay.

## Reproduction

The implementation applies to the tree at sei-protocol/axion commit
`5f2bddec871c5a090f92ca928a6a5531d602938f`. Run from the repository root.
Fixture generation uses an authorized checkout of sei-load at
`d0506ff4477d1f32ac3ad712a10f2eafdb7c75de` with Go 1.27.5. The fixture
script works in a temporary copy and verifies all eighteen generated files.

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
