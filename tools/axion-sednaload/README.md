# Axion Sedna benchmark

Use a disposable devnet. The deterministic keys are public and surplus Sedna deposits cannot be withdrawn.

Start committee validators with the `sedna` feature, an active `sedna_height` and real EVM balances in genesis. With an active SIP-5 registry, build validators with `pq,sedna`, bind the test accounts and choose `--auth mldsa65` or `--auth mldsa44`. The classical examples below assume an inactive registry. Give the payload sender enough for gas and value. Give a separate sponsor enough for deposits and transfer gas. For example, seeds 1 and 2 correspond to these addresses.

| Seed | Role | EVM address |
| --- | --- | --- |
| 1 | Sender | `0x1a642f0e3c3af545e7acbd38b07251b3990914f1` |
| 2 | Sponsor | `0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c` |

Supply one `--lane <64-hex-validator-key>=<http-rpc-url>` per validator or pass a JSON array of objects with `lane` (32 byte values) and `rpc_url` (string) in `--lanes-file`. Use the validator's own RPC for each lane. The first reachable endpoint observes execution and receives plain transactions and deposit transfers.

```sh
cargo build --locked --release -p axion-sednaload
target/release/axion-sednaload --lanes-file lanes.json --mode plain --count 100 --json
target/release/axion-sednaload --lanes-file lanes.json --funding-seed 2 --variant rateless --count 100 --json
target/release/axion-sednaload --lanes-file lanes.json --funding-seed 2 --variant mds --count 100 --json
```

The default chain ID is 1328. Use equally provisioned fresh chains for like-for-like comparisons. Each sender starts at its pending nonce. An explicit `--start-nonce` must match. In count mode the next nonce waits for a receipt. In ramp mode each wave has at most one payload per sender, with receipt collection overlapping later waves. To run several payloads per batch, supply multiple funded senders, for example `--seed 1,3,4,5`. The count is the total across senders. Use the same senders in both modes.

## Comparing rateless plans

The rateless client starts with the certified fixed-width plan. When feasible it sends one wider symbol per lane, preserving the fan-out and the required lane counts for both reconstruction and inclusion. It keeps the original plan if the shorter bundle cannot support its gas reservation, the width cannot be encoded, or a nonzero bounty or fixed bid was requested. Planning happens before signing and funding. Changing a plan changes the deposit address.

For a matched comparison, run the same command twice on fresh chains, adding `--fixed-symbol-grid` to one run. Keep the payload size, seeds, ramp, expiry, funding and concurrency identical. The default `--payload-bytes` is 1024. Use `--payload-bytes 0` for transfers with empty calldata. In ramp mode `--sedna-in-flight` controls simultaneous funded payloads within one wave. The default is four. Use one for the original serial fan-out or if a validator has a single RPC verifier. The client processes results in submission order. In both modes up to four independent senders can sign concurrently. Lane selection and nonce advancement still follow seed order.

To isolate the accumulator, run the five-lane benchmark with 300 synthetic payloads per road and both shared and distinct expiries.

```sh
RAYON_NUM_THREADS=4 cargo test --release --locked -p axion-sedna --test bench_compare compare_five_lane_plans -- --ignored --nocapture
```

To compare signing, envelope construction, PQ verification, local admission checks and road processing with actual signed transfers, use the CPU benchmark. It reports the median per payload over seven waves of 96 transactions. The cold and warm runs use identical inputs. The warm run reuses checks only for bundles addressed to one simulated validator. The sponsor and payload signing times are per signature before concurrency. The fee lookup assumes sufficient funds. RPC, chain state, ordering, execution and sealing are outside this measurement.

```sh
RAYON_NUM_THREADS=1 cargo test --release --locked -p axion-sednaload --bin axion-sednaload costs::five_lane_costs -- --ignored --nocapture
```

On a live validator compare changes in `axion_sedna_verified_bundles_total`, `axion_sedna_dropped_capacity_total`, `axion_sedna_dropped_invalid_total` and `axion_sedna_decoded_payloads_total`. The counter `axion_sedna_reused_checks_total` counts distinct local bundles that reused both signature checks. A capacity drop can be a surplus bundle. Only successful payload receipts count as executed transactions. Parent-state wait time is recorded separately in `axion_stage_wait_seconds_total{stage="decode",on="sedna_parent"}`.

## Funding

Before signing, the client uses `eth_gasPrice` and the same wire, gas reservation and decoding costs as the validator to quote the bid. A fixed `--fee-per-byte` must cover this quote. Price changes during a run can still cause rejection. Each payload gets one round of addressed bundles. The optional `--max-misses` setting tracks RPC failures only.

The bid, expiry and signed payload determine the deposit address. Without `--funding-seed`, the tool checks the existing balance and stops on a shortfall. With a sponsor it first checks for outstanding transfers. It reads up to 16 deposit balances concurrently and stops before sending any funds if a read fails. Only shortfalls for one copy of every planned bundle consume sponsor nonces.

The client prepares up to four sponsor signatures concurrently. It checks expiry immediately before each transfer and waits for its acknowledgement before sending the next nonce. This is separate from `--sedna-in-flight`, which controls payload fan-out. The client waits for successful funding receipts before checking deposit visibility across the selected lanes in parallel. Each payload needs enough visible rows to decode. The tool reports skipped lanes in `bundles_skipped` and excludes their bytes from wire totals. A failed run can leave funds at those addresses. The separate EVM gas charges and any declared bounty are outside the deposit.

## Reading the result

- In JSON output with `--ramp`, each step records `preparation_ms` for payload signing and coding, `funding_ms` for deposit checks, transfers, funding receipts and visibility, `submission_ms` for paced payload submissions and `receipt_drain_ms` for remaining receipts at the end of the step. The times omit wave scheduling waits and price and height queries outside those phases. The receipt drain overlaps no earlier work. It excludes time already spent waiting in the background.
- Check `funding_txs` against payload count. A fresh deposit per payload adds one signed EVM transfer and requires an applied funding road before submission. With a single sponsor, even parallel signing leaves an ordered head read and transfer acknowledgement per top-up. A single client with a mean response time of 1 ms for each of these calls can fund at most 500 fresh payloads per second, before the other stages.
- `verification_busy` and `mempool_full` count explicit RPC refusals with those Axion messages, including failures on surplus lanes. Transport failures remain unclassified. Compare them with the validator's separate post-finality capacity counter.

- `txs_submitted` counts matching raw transaction acknowledgements or enough acknowledged symbols to meet the coding threshold. `submission_tps` uses only the submission intervals.
- `txs_executed` counts successful receipts matching the hash of the signed EVM payload. `execution_tps` divides this count by wall time including preparation, any funding, submission and receipt polling. This measures the full client workflow.
- `funding_txs`, `funding_wei` and `funding_wire_bytes` describe acknowledged deposit transfers. They are separate from payload counts and `total_wire_bytes`, which measures encoded transactions or bundles without JSON-RPC overhead.
- `txs_reverted`, `txs_timed_out` and `receipt_errors` distinguish unsuccessful execution, missing receipts and invalid or failed RPC observations. The default wait is 10 seconds per receipt batch, adjustable with `--receipt-timeout-ms`. A failed or incomplete run exits nonzero and reports `stop_reason`.
