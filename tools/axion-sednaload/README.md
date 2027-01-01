# Axion Sedna benchmark

Use a fresh, disposable V9 test chain. These deterministic keys are public. Run the same revision on all validators and set an active `sedna_height` for the coded runs. For ML-DSA, build the node with `pq,sedna`, enable SIP-5 and bind each sender's public key in genesis. Give every sender enough balance for its own gas and value. No sponsor or Sedna deposit is needed. Anyone can submit shards without paying for admission or reconstruction.

Supply one `--lane <64-hex-validator-key>=<http-rpc-url>` per validator or pass a JSON array of objects with `lane` (32 byte values) and `rpc_url` (string) in `--lanes-file`. Use the validator's own RPC for each lane. The first reachable endpoint observes execution and receives plain transactions. The default chain ID is 1328.

## Optional CPU placement on Linux

Build the loader with `cargo build --release --locked -p axion-sednaload --features cpu-pinning`. To place validators too, build `axion-follow` with `--features pq,sedna,cpu-pinning`. The feature alone keeps the inherited CPU mask.

On a host with logical CPUs 0 through 8 available, for example, start the five validators with `axion node --cpu-affinity 0` through `--cpu-affinity 4` respectively, keeping their usual node arguments. Add `--cpu-affinity 5-8` to each loader command. The flag overrides `AXION_CPU_AFFINITY` and applies before the Tokio runtime starts. Unavailable CPUs and builds without pinning support reject explicit requests.

Use the same placement and pool sizes for both benchmark modes. Set thread counts explicitly when isolating placement effects, since automatic pool sizing can change with affinity. See [CPU pinning](../../docs/configuration.md#optional-linux-cpu-pinning) for details.

## Compare the two kinds of batching

Run each command on a fresh chain with the same provisioned accounts. Set `--auth mldsa44` for the second scheme. The default `--payload-bytes 1024` adds 1 KiB of calldata to each transaction.

```sh
cargo build --locked --release -p axion-sednaload
bench=target/release/axion-sednaload
args=(--lanes-file lanes.json --auth mldsa65 --seed 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 --count 128 --block-receipts --json)
"$bench" "${args[@]}" --mode plain
"$bench" "${args[@]}" --mode sedna --microbatch-size 1 --shard-batch-size 1
"$bench" "${args[@]}" --mode sedna --microbatch-size 1 --shard-batch-size 32
"$bench" "${args[@]}" --mode sedna --microbatch-size 8 --shard-batch-size 32
```

| Option | Default | Effect |
| --- | --- | --- |
| `--round-proofs` | disabled | V8 Merkle proofs for rounds with at least three lanes. This adds 100 bytes per bundle at 32 lanes after planning. Each member still has a separate account signature. |
| `--value` | 1 | Wei sent per transaction in both modes. Use `--value 0 --payload-bytes 0` for zero-value transfers without calldata. Each sender still pays gas. |
| `--microbatch-size` | 8 | Group 1 to 32 independently signed transactions under one coded commitment. A singleton uses the original raw payload. |
| `--adaptive-batching` | disabled | In paced Sedna runs, collect ready signatures and prefer complete groups when more signed transactions can become ready. |
| `--extra-wire-percent` | 3 | Allow 0 to 16% more bytes than the trimmed seed to reduce reconstruction work. The planner selects the threshold and number of contacted lanes for the eligible committee. Only flexible rateless Sedna plans use this allowance. The loader rejects an explicit value with plain mode, MDS, a fixed symbol grid or a nonzero `--bounty`. |
| `--shard-batch-size` | 32 | Send up to 64 coded payloads to each validator per call. A value of 1 selects `sedna_sendBundle`. Larger values use `sedna_sendBundles` with 1 MiB maximum decoded bytes per request. |
| `--sedna-in-flight` | 4 | Maximum concurrent sets of per-validator requests. |
| `--expiry-spread` | 1 | Rotate successive Sedna payloads across this many expiry heights, starting at `--expiry-window` (default 32) roads after the observed head. The last offset must be at most 1,000. |
| `--max-misses` | disabled | Track lane failures in submission order and exclude repeatedly failing lanes from subsequent plans. |
| `--variant` | rateless | Use `mds` for a fixed-threshold comparison. |
| `--fixed-symbol-grid` | disabled | Compare against the original fixed widths. A nonzero informational bounty also selects this grid. |

Each transaction keeps its own signature, nonce, gas limit and hash. The first sender's dissemination key signs the outer envelope. Keep `--gas-limit` within the network transaction cap for both singletons and individual group members. RPC admission can accept a larger outer reservation because a group reserves the sum of its members' gas limits. A singleton above the transaction cap is dropped after reconstruction. The client shrinks groups that exceed 128 KiB or have no certified plan. Choose a size whose combined reservation fits the network road and lane limits. A group can fail to reconstruct as a whole. A well-framed group can contain a mix of successful, reverted and dropped transactions.

## Sender pool and pacing

Before timing the first step, the loader reads pending nonces in windows of 16 accounts. Each reply is applied to its original sender. Both modes use this setup and include its cost in whole-run elapsed time.

Both modes allow one outstanding transaction per account. The loader primes a bounded set of signatures before starting the step clock. Up to four signing jobs run concurrently. While a transfer is in flight, the loader can sign its successor, but it dispatches that successor only after a successful receipt for the previous hash. A slow receipt stalls only its own sender. With `--max-misses`, the loader applies lane observations in issue order and processes receipts as replies arrive. At dispatch, a quote older than one second is refreshed. Ready transactions priced below the refreshed quote are signed again at the same nonce. Coding happens near dispatch so a long queue of signed transactions does not use up the shard expiry window.

The default seed gives one sender. Supply enough funded accounts to cover the target rate times the measured time to a receipt, with headroom. For example, 2,000 tx/s at 200 ms requires at least 400 accounts. Pass a comma-separated list such as `--seed "$(seq -s, 1 512)"` with the corresponding genesis accounts. IDs 1 through 255 retain their repeated-byte ML-DSA keys. ID 0 remains an alias of 1. IDs above 255 use the same derivation as `axion-pqload`, taking Keccak-256 of the ASCII bytes `axion-pqload` followed by the unsigned 64-bit big-endian index. Classical mode also uses that derivation for ID 255 because the all-ones key is invalid. An explicit `--start-nonce` must match each sender's pending nonce.

For ML-DSA, fund the address returned by `axion_pq_auth::pq_address(alg, public_key)` and bind the same algorithm and public key at that address in the SIP-5 registry. The selected algorithm affects the address. Even when the seed bytes match, `axion-pqload net` funds a secp256k1-derived address with a PQ binding. That account does not fund this loader's ML-DSA sender.

Use `--ramp 100:2s,500:2s` in place of `--count` for paced tests. Each step schedules the rounded product of target rate and hold time across all senders. By default a coded send contains at most roughly 32 ms of offered traffic, with a minimum of one transaction. Its last scheduled slot determines the send deadline. When only some senders are ready, the loader allows a 1 ms coalescing interval and dispatches a partial batch. Signing, RPC latency and a small sender pool can still limit the achieved rate. Each step drains before the next step begins.

With `--adaptive-batching`, a loader can expand its 32 ms window to fit one complete group when it has enough senders and the group fits within 48 ms of traffic. For example, 40 loaders at 750 tx/s each can send groups of 32 instead of stopping at 24. At 500 tx/s, groups of 32 would take 64 ms, so the cap stays at 16. Each request still waits for its own last scheduled slot.

The loader collects up to four finished signing jobs before deciding what to send. When a group fits within 48 ms of traffic, it gives an incomplete request up to two groups' worth of signing time, capped at 8 ms. Waiting for receipts alone keeps the usual 1 ms interval. A partial request can send complete groups and leave the remaining signed members for the next request. When at least one group fits, the loader rounds a non-final request cap down to a whole number of groups. A 64-transaction cap with groups of 12 sends 60 transactions when full. The last request can use the entire cap, including a partial group.

## Forty-lane zero-transfer replay

This release benchmark constructs consecutive 150 ms cuts with the real loader, 40 eligible lanes, 13 potential omissions, fresh nonces and one ML-DSA-65 signature per transfer. All planned lanes deliver. It times preparation on the validator, the production accumulator, checkpoint changes, member decoding and signature verification with in-memory public keys. It excludes sender work, RPC, consensus, state lookups, execution and disk. Check the number of transfers verified, deferrals and drops before interpreting timings. A replay rate is an input rate.

```sh
export RAYON_NUM_THREADS=8 SEDNA_GROUP=32 SEDNA_TXS=4512 SEDNA_CUTS=12
for proofs in 0 1; do
  SEDNA_ROUND_PROOFS=$proofs cargo test --release --locked -p axion-sednaload \
    --bin axion-sednaload forty_lane_costs -- --ignored --nocapture
done
```

Set `SEDNA_GROUP=1 SEDNA_TXS=1200 SEDNA_EXPIRIES=4` to check single transfers at 8,000 TPS. The replay can spread groups over several adjacent expiries to isolate CPU costs. The default uses one expiry per cut. Each expiry can contain 8,192 IDs and rows combined, so many singletons sharing an expiry can hit that limit first. Memory usage grows with the number and size of prepared cuts.

For a network run use `--mode sedna --round-proofs --auth mldsa65 --value 0 --payload-bytes 0 --gas-limit 160000 --microbatch-size 32 --adaptive-batching --block-receipts`. Use the same transaction flags and accounts for the plain control. At 30,000 TPS and 500 ms receipt latency the loaders collectively need at least 15,000 funded senders. Use disjoint accounts across loaders and compare the combined attempted, submitted and executed rates. A client must have the signed members available together before coding. Validators do not combine independent wallet submissions.

For a 40-lane committee with 13 possible omissions, 4,512 transfers form 141 complete groups. Each group contains 32 signed inputs of 3,383 bytes and 390 bytes of framing. The table assumes 160,000 gas per transfer, round proofs and all selected lanes delivering in one cut. The planner measures the wire allowance against the trimmed plan before adding round proofs. The byte totals include these proofs and exclude transport framing.

| `--extra-wire-percent` | Lanes required / contacted | Bundle bytes per cut | Proposal gas per cut | Groups fitting the reconstruction budget |
| --- | --- | ---: | ---: | ---: |
| 3 (default) | 19 / 32 | 27,667,584 | 1,215,866,688 | 143 |
| 6 | 18 / 31 | 28,192,950 | 1,243,309,095 | 151 |
| 7 | 17 / 30 | 28,785,150 | 1,273,978,710 | 160 |
| 9 | 16 / 29 | 29,461,245 | 1,308,480,000 | 171 |
| 12 | 15 / 28 | 30,233,784 | 1,347,586,632 | 182 |
| 16 | 14 / 27 | 31,122,225 | 1,392,277,005 | 195 |

Lower thresholds reduce reconstruction work and raise aggregate proposal gas. The sender no longer caps the percentage increase in proposal gas. For these 141 groups, allow room above the proposal gas in `epoch.max_gas` and above 721,920,000 in `block_gas_limit` for full execution reservations. Check the per-lane `epoch.max_gas_wanted` too. At 16% each selected lane reserves 365,715 gas per group. A lane selected by all 141 groups would need 51,565,815 gas to fit them in one lane block, above the 50,000,000 default.

Extra groups, repairs and other traffic consume capacity too. The last column accounts only for the reconstruction budget. It does not guarantee execution within 150 ms. Set `SEDNA_EXTRA_WIRE_PERCENT=16` in either replay to test the last row.

### Matched execution replay

The pipeline test includes registry reads, signature verification, ordering, Block-STM, sealing and in-memory commit. It uses consecutive cuts and 40 synthetic lanes, with all selected lanes delivering. It excludes sender work, RPC, networking, consensus and disk. The default timing sums sequential decode, plan and commit for each cut. Each arm checks successful receipts against the input hashes and counts one ML-DSA-65 verification per transaction. Use separate processes to isolate the signature cache.

```sh
for plain in 1 0; do
  RAYON_NUM_THREADS=9 SEDNA_GROUP=32 SEDNA_GROUPS=141 SEDNA_EXPIRIES=1 SEDNA_EXEC_CUTS=40 SEDNA_PLAIN=$plain \
    cargo test --release --locked -p axion-pipeline --features pq,sedna \
    --test sedna_road forty_lane_execution -- --ignored --nocapture
done
```

Set `SEDNA_PIPELINED=1` to let the decoder work one cut ahead while the previous cut executes. By default both stages share the global Rayon pool. Reads for gas accounting wait for the applied parent. This uses the replay decoder, so on retry-first cuts it can also wait before authenticating the bundles. Live validators authenticate before that wait and can use separate thread pools.

In this mode `interval` measures the time between completed commits. The first interval includes pipeline startup. The summary counts intervals above 150 ms, and `tps` divides all successful receipts by elapsed time from startup through the last commit. This includes any receipt checks and admission cache inserts on the critical path. Use the sequential mode to compare individual stage costs.

In this example each group supplies 32 independently signed, zero-value transfers without calldata. The plain arm submits them individually. The Sedna arm codes them together and uses round proofs. Use 112, 128 or 141 groups for 3,584, 4,096 or 4,512 transfers per cut respectively. Raising `SEDNA_EXEC_CUTS` from its default of 8 to 40 includes expiry pruning. All input cuts are held in memory before timing. Keep the group size, group count, cut count and thread count identical across arms.

To disable coding groups, replace those settings with `SEDNA_GROUP=1 SEDNA_GROUPS=1800 SEDNA_EXPIRIES=8 SEDNA_EXEC_CUTS=16` for 12,000 TPS offered. These are individual signed transfers with a separate Sedna ID for each one. The benchmark distributes them evenly across eight adjacent expiry heights to stay within the per-expiry row cap. For the same expiry distribution in a network test use `--microbatch-size 1 --expiry-window 32 --expiry-spread 8`. A common expiry may hit the row cap well before reaching this load.

For 16,000 TPS offered use `SEDNA_GROUPS=2400 SEDNA_EXPIRIES=12` with `SEDNA_GROUP=1`. Allow for the closed IDs from earlier cuts that still count against each expiry. With round proofs and all lanes delivering, a 3,383-byte singleton in the default 9-of-21 plan has 21 bundles of 792 bytes each and costs 32,805 V9 reconstruction units. A 150,000,000-unit cut can schedule at most 4,572 of these solves, up from 3,474 under V8.

To stress execution at 30,080 TPS offered, use `SEDNA_GROUP=1 SEDNA_GROUPS=4512 SEDNA_EXPIRIES=32` and 150 ms cuts. With no backlog, a busy expiry holds at most 4,512 IDs and 141 × 21 incoming rows, within the 8,192-row cap. The replay splits lane metadata at the per-block transaction and byte limits and prints the first cut's wire size, block count and gas. It bypasses proposal selection, lane production and certification.

For a matched Sedna comparison, set `SEDNA_LOOKAHEAD=0` or `1` with `SEDNA_PIPELINED=1`. Both settings authenticate before waiting for the applied parent. With `0`, the decoder prepares and ingests each cut in sequence. With `1`, it can prepare the next cut while the current cut waits or ingests. The decoder can prepare at most one future cut. Gas accounting, reconstruction priority and checkpoint updates remain in cut order. With Sedna configured and at least two recovery workers, the live pipeline uses one of its four fetch slots for this handoff. A single recovery worker prepares and ingests in sequence. The replay can force either mode for comparison. Leaving the variable unset preserves the original replay path.

```sh
for ahead in 0 1; do
  RAYON_NUM_THREADS=9 SEDNA_PLAIN=0 SEDNA_GROUP=1 SEDNA_GROUPS=4512 SEDNA_EXPIRIES=32 \
    AXION_RECOVER_THREADS=8 SEDNA_EXEC_CUTS=40 SEDNA_ADMISSION_LEAD=2 \
    SEDNA_PIPELINED=1 SEDNA_LOOKAHEAD=$ahead SEDNA_LOOKAHEAD_WINDOW=5 \
    cargo test --release --locked -p axion-pipeline --features pq,sedna \
    --test sedna_road forty_lane_execution -- --ignored --nocapture
done
```

With explicit lookahead, setting `AXION_RECOVER_THREADS` uses a separate validator recovery pool and sets both pools to bulk priority. The pipelined plain control also uses that pool when configured, with no shard preparation or retry wait. Leave the thread setting unset to compare on a shared pool.

The five-cut windows above repeat the sequence 0, 1, 1, 0 in the first process and 1, 0, 0, 1 in the second. Each mode sees every cut height across the two processes. The per-mode summaries include the first interval of every window. Pool transaction counts and elapsed seconds across processes before dividing. Omit `SEDNA_LOOKAHEAD_WINDOW` to run a single mode throughout each process.

With explicit lookahead, the replay defaults to `SEDNA_FOLD_AHEAD=1` and `SEDNA_PREDECODE=1`. The ordered decoder folds authenticated rows into its private accumulator while a required parent is still applying. On ordinary-first cuts it can also reconstruct a fresh queue that fits the work limit and the gas left after reserving the entire ordinary prefix. Any older deferred work disables the preview. On retry-first cuts it stops after folding because due retries can consume all the gas. Live decoding skips the extra handoff if the parent is already applied.

The applied parent still determines gas, retry priority and the final set of payloads. A smaller budget can select a noncontiguous subset. For single SIP-5 auth envelopes, the decoder can reuse an early parse only when the chain configuration and every selected byte in order match. Signature verification and individual gas checks still run. A disconnect discards unfinished work and restores from applied state.

Set `SEDNA_PREDECODE=0` with `SEDNA_FOLD_AHEAD=1` to measure folding alone. With `SEDNA_FOLD_AHEAD=0`, both steps wait for the parent. These switches affect only the replay.

To compare early reconstruction and parsing on matched cuts, run the loop below with `SEDNA_FOLD_AHEAD=1 SEDNA_PREDECODE=$fold SEDNA_PREDECODE_WINDOW=5` in place of `SEDNA_FOLD_AHEAD=$fold`. This alternates the preview in five-cut windows using the same sequence as the lookahead comparison. Keep lookahead fixed and pool the reported `predecode` totals across processes. Keep `SEDNA_ORDINARY_TXS=1` for this comparison. Shard-only traffic waits for the parent only on retry-first cuts, where both settings skip the preview.

Set `SEDNA_ORDINARY_TXS` to add independently signed ordinary transfers per cut from distinct additional accounts. The default is zero. One ordinary transfer alongside shards exercises parent-dependent gas reservation on seven of every eight cuts, compared with one of eight for shard-only traffic. The plain control also includes the additional transfers. Compare both schedules with identical inputs and worker counts.

```sh
for fold in 0 1 1 0; do
  RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=4 SEDNA_PLAIN=0 \
    SEDNA_GROUP=1 SEDNA_GROUPS=4512 SEDNA_ORDINARY_TXS=1 SEDNA_EXPIRIES=32 \
    SEDNA_PIPELINED=1 SEDNA_LOOKAHEAD=1 SEDNA_FOLD_AHEAD=$fold \
    SEDNA_ADMISSION_LEAD=2 SEDNA_EXEC_CUTS=40 \
    cargo test --release --locked -p axion-pipeline --features pq,sedna \
    --test sedna_road forty_lane_execution -- --ignored --nocapture
done
```

For an unbatched plain versus Sedna comparison, run both with the same worker counts and check that `input_hash` matches. Before timing, the benchmark sorts the signed transaction hashes within each cut and computes a digest over the cuts in height order. The plain control ignores `SEDNA_LOOKAHEAD` and `SEDNA_ADMISSION_LEAD`. Leave `SEDNA_LOOKAHEAD_WINDOW` unset for this comparison.

```sh
for plain in 1 0 0 1; do
  RAYON_NUM_THREADS=9 AXION_RECOVER_THREADS=8 SEDNA_PLAIN=$plain \
    SEDNA_GROUP=1 SEDNA_GROUPS=4512 SEDNA_EXPIRIES=32 SEDNA_EXEC_CUTS=40 \
    SEDNA_PIPELINED=1 SEDNA_LOOKAHEAD=1 SEDNA_ADMISSION_LEAD=2 \
    cargo test --release --locked -p axion-pipeline --features pq,sedna \
    --test sedna_road forty_lane_execution -- --ignored --nocapture
done
```

With round proofs the rotating assignment places 94,752 bundles in 80 blocks across 40 lanes. The bundles total 75,043,584 bytes (71.6 MiB). For a live run use a PQ Sedna chain with at least two blocks per lane range, `epoch.max_gas` of at least 1,684,501,056 and `block_gas_limit` of at least 721,920,000. These are lower bounds for this traffic alone. Delivering every bundle at this rate requires about 500 MB/s per validator before framing, consensus traffic or retransmissions. Actual lane imbalance or missed cuts can increase the requirement.

On active PQ Sedna roads the default proposal policy permits 80 MiB total, including at most 64 MiB of ordinary transactions and evidence. A strict 64 MiB override will trim the workload. Use `SEDNA_GROUPS=3800` with the same expiry spread to fit 64 MiB and a single block per lane under the replay's assignment.

Run `cargo test --release --locked -p axion-validator --features pq,sedna --lib forty_lane_sedna_proposal -- --ignored` to check proposal selection, persistence and follower retrieval. The fixture uses 40 signed lanes with representative lengths, tags and gas. One validator has enough voting weight to certify the road locally. After a restart, a follower fetches all 80 blocks from disk and checks the commit certificate and byte count.

By default the replay starts each cut without local admission receipts. Set `SEDNA_ADMISSION_LEAD=0` to admit the current cut on lane 0 before execution. Use `SEDNA_ADMISSION_LEAD=2` to admit two subsequent cuts as well. The benchmark verifies those local bundles before timing and inserts their receipts before each decode. Sequential timings exclude those inserts. It generates extra inputs so the final measured cut has the same lead. This simulates cache residence only. It does not model queue limits, admission latency or consensus.

The live validator counts queued, sealed and finalized bundles awaiting execution against a separate Sedna allowance. The count cap is the smaller of the configured mempool size and 8,192. The wire buffer cap stays at 8 MiB. At 21 bundles per transfer and 12,000 transfers per second across 40 lanes, a lane receives 6,300 bundles per second on average, or 945 per 150 ms cut. Three such cuts of 792-byte bundles take 2,835 slots and about 2.14 MiB. Account for uneven lane traffic and spare buffer capacity. Monitor `mempool_full` alongside expiry and capacity counters. The separate 8,192-entry receipt cache keeps only verification inputs and has no effect on admission limits.

## Five-validator comparison

Use the same validator build, tick interval, accounts, transaction size and offered rate in each arm. Start a fresh chain per arm and omit `sedna_height` for the plain control. For example, with 1,024 funded ML-DSA-65 senders and five entries in `lanes.json`, run the following commands separately.

```sh
bench=target/release/axion-sednaload
args=(--lanes-file lanes.json --auth mldsa65 --seed "$(seq -s, 1 1024)" --ramp 2000:2s --block-receipts --json)
"$bench" "${args[@]}" --mode plain
"$bench" "${args[@]}" --mode sedna
"$bench" "${args[@]}" --mode sedna --extra-wire-percent 6
"$bench" "${args[@]}" --mode sedna --adaptive-batching
"$bench" "${args[@]}" --mode sedna --extra-wire-percent 6 --adaptive-batching
```

Alternate the order on repeated runs. For each configuration, divide the total executed transaction count by total step time including the receipt drain. Divide that rate by the matching plain rate to measure throughput retention. Check the attempted and submitted rates too. A generator that falls behind the target can hide spare validator capacity.

## Measurements

Use the JSON `ramp_steps` to distinguish offered load from observed throughput. Each step reports pre-signing and setup separately in `preparation_ms`. All three rates use wall time from the end of preparation, including sender stalls. A successful step uses at least its full hold duration for every rate.

| Count | Rate | Through |
| --- | --- | --- |
| `txs_attempted` | `achieved_attempt_tps` | Last dispatch |
| `txs_submitted` | `achieved_submission_tps` | Last RPC response, counting accepted transactions |
| `txs_executed` | `achieved_execution_tps` | Final receipt drain |

`txs_scheduled` records the target count. `nonce_wait_ms` measures time spent past a dispatch deadline with every sender outstanding and RPC capacity available. `receipt_drain_ms` measures the tail after the last RPC response. The top-level `attempt_tps`, `submission_tps` and `execution_tps` also include initial account setup, step preparation and intervening drains.

Compare `txs_executed` and elapsed time. Only successful receipts for original member hashes count as executions. `coded_payloads` counts commitments, `bundles_sent` counts addressed shards, and `shard_requests` counts the submission RPCs after paging. `total_wire_bytes` counts raw submissions before JSON hex encoding. RPC acknowledgement alone does not establish inclusion. If replies fall short of the acknowledgement threshold, the loader reports a submission failure and stops sending. It still checks receipts for every dispatched hash until completion or timeout. A lost reply can therefore leave `txs_executed` higher than `txs_submitted`.

The default polls each transaction hash. On isolated devnets, add `--block-receipts` to all runs to scan `eth_getBlockReceipts` from the first block after the head observed before submission. One cursor retries missing blocks and credits only dispatched transaction hashes. It buffers matching receipts that arrive before the corresponding RPC response. After an idle interval it refreshes the head before dispatch. While any hash is outstanding it reads each intervening block in order. The receipt timeout runs independently for each transaction after its submission RPC finishes. This can also download unrelated receipts.

Compare validator counter deltas for `axion_sedna_verified_bundles_total`, `axion_sedna_reused_checks_total`, `axion_sedna_dropped_capacity_total`, `axion_sedna_dropped_invalid_total` and `axion_sedna_decoded_payloads_total`. A decoded payload can include many transactions. A capacity drop can be a surplus bundle. Parent-state wait time is recorded separately in `axion_stage_wait_seconds_total{stage="decode",on="sedna_parent"}`.

The following local CPU comparisons exclude RPC, ordering, execution and sealing. The first exercises 300 synthetic payloads with shared and distinct expiries. The second uses 96 signed transfers, with 1, 4, 8 or 16 transactions per coded payload. It reports the median of seven runs per original transaction. Cold roads verify all bundles and warm roads reuse successful checks for one validator’s own lane. The road measurement ends after reconstruction, frame validation and checkpoint generation. ML-DSA verification is timed separately.

```sh
RAYON_NUM_THREADS=4 cargo test --release --locked -p axion-sedna --test bench_compare compare_five_lane_plans -- --ignored --nocapture
RAYON_NUM_THREADS=1 cargo test --release --locked -p axion-sednaload --bin axion-sednaload costs::five_lane_costs -- --ignored --nocapture
```
