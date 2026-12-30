# Axion Sedna benchmark

Use a fresh, disposable V5 test chain. These deterministic keys are public. Run the same revision on all validators and set an active `sedna_height` for the coded runs. For ML-DSA, build the node with `pq,sedna`, enable SIP-5 and bind each sender's public key in genesis. Give every sender enough balance for its own gas and value. No sponsor or Sedna deposit is needed. Anyone can submit shards without paying for admission or reconstruction.

Supply one `--lane <64-hex-validator-key>=<http-rpc-url>` per validator or pass a JSON array of objects with `lane` (32 byte values) and `rpc_url` (string) in `--lanes-file`. Use the validator's own RPC for each lane. The first reachable endpoint observes execution and receives plain transactions. The default chain ID is 1328.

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
| `--microbatch-size` | 8 | Group 1 to 32 independently signed transactions under one coded commitment. A singleton uses the original raw payload. |
| `--shard-batch-size` | 32 | Send up to 64 coded payloads to each validator per call. A value of 1 selects `sedna_sendBundle`. Larger values use `sedna_sendBundles` with 1 MiB maximum decoded bytes per request. |
| `--sedna-in-flight` | 4 | Maximum concurrent sets of per-validator requests per wave. |
| `--max-misses` | disabled | Track lane failures in submission order and exclude repeatedly failing lanes from subsequent waves. |
| `--variant` | rateless | Use `mds` for a fixed-threshold comparison. |
| `--fixed-symbol-grid` | disabled | Compare against the original fixed widths. A nonzero informational bounty also selects this grid. |

Each transaction keeps its own signature, nonce, gas limit and hash. The first sender's dissemination key signs the outer envelope. Keep `--gas-limit` within the network transaction cap for both singletons and individual group members. RPC admission can accept a larger outer reservation because a group reserves the sum of its members' gas limits. A singleton above the transaction cap is dropped after reconstruction. The client shrinks groups that exceed 128 KiB or have no certified plan. Choose a size whose combined reservation fits the network road and lane limits. A group can fail to reconstruct as a whole. A well-framed group can contain a mix of successful, reverted and dropped transactions.

The loader signs up to four independent transactions concurrently. A wave uses at most one nonce per sender and waits for receipts before reusing a sender. **With only the default seed, every wave contains one transaction.** Use enough distinct seeds to exercise both levels of batching. The count is the total across all senders. An explicit `--start-nonce` must match each pending nonce.

For paced tests pass `--ramp 100:2s,500:2s` in place of `--count`. The loader limits the number of transactions coalesced per send to roughly 32 ms of offered traffic, with a minimum of one. A batch is due when its last member is due. Signing, RPC latency and receipt waits can keep the actual rate below target. Over several waves the number of senders and receipt latency can limit this closed-loop measurement.

## Measurements

Compare `txs_executed` and elapsed time. Only successful receipts for original member hashes count as executions. `coded_payloads` counts commitments, `bundles_sent` counts addressed shards, and `shard_requests` counts the submission RPCs after paging. `total_wire_bytes` counts raw submissions before JSON hex encoding. RPC acknowledgement alone does not establish inclusion. If replies fall short of the acknowledgement threshold, the loader reports a submission failure and stops sending. It still checks receipts for every dispatched hash until completion or timeout. A lost reply can therefore leave `txs_executed` higher than `txs_submitted`.

The default polls each transaction hash. On isolated devnets, add `--block-receipts` to all runs to scan `eth_getBlockReceipts` from the first block after the head observed before submission. The client retries missing blocks and credits only requested hashes. This can also download unrelated receipts.

Compare validator counter deltas for `axion_sedna_verified_bundles_total`, `axion_sedna_reused_checks_total`, `axion_sedna_dropped_capacity_total`, `axion_sedna_dropped_invalid_total` and `axion_sedna_decoded_payloads_total`. A decoded payload can include many transactions. A capacity drop can be a surplus bundle. Parent-state wait time is recorded separately in `axion_stage_wait_seconds_total{stage="decode",on="sedna_parent"}`.

The following local CPU comparisons exclude RPC, ordering, execution and sealing. The first exercises 300 synthetic payloads with shared and distinct expiries. The second uses 96 signed transfers, with 1, 4, 8 or 16 transactions per coded payload. It reports the median of seven runs per original transaction. Cold roads verify all bundles and warm roads reuse successful checks for one validator’s own lane. The road measurement ends after reconstruction, frame validation and checkpoint generation. ML-DSA verification is timed separately.

```sh
RAYON_NUM_THREADS=4 cargo test --release --locked -p axion-sedna --test bench_compare compare_five_lane_plans -- --ignored --nocapture
RAYON_NUM_THREADS=1 cargo test --release --locked -p axion-sednaload --bin axion-sednaload costs::five_lane_costs -- --ignored --nocapture
```
