# Axion Sedna benchmark

Use a disposable devnet. The deterministic keys are public and surplus Sedna deposits cannot be withdrawn.

Start committee validators with the `sedna` feature, an active `sedna_height`, an inactive SIP-5 registry, and real EVM balances in genesis. Give the payload sender enough for gas and value. Give a separate sponsor enough for deposits and transfer gas. For example, seeds 1 and 2 correspond to these addresses.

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

The default chain ID is 1328. Use equally provisioned fresh chains for like-for-like comparisons. Each sender starts at its pending nonce. An explicit `--start-nonce` must match. Independent Sedna IDs can finish out of order, so the next nonce waits for a receipt. To run several payloads per batch, supply multiple funded senders, for example `--seed 1,3,4,5`. The count is the total across senders. Use the same senders in both modes.

## Funding

Before signing, the client uses `eth_gasPrice` and the same wire, gas reservation and decoding costs as the validator to quote the bid. A fixed `--fee-per-byte` must cover this quote. Price changes during a run can still cause rejection. Each payload gets one round of addressed bundles. The optional `--max-misses` setting tracks RPC failures only.

The bid, expiry and signed payload determine the deposit address. Without `--funding-seed`, the tool checks the existing balance and stops on a shortfall. With a sponsor it checks for outstanding transfers and enough time before expiry, transfers the shortfall for one copy of every planned bundle and waits for successful funding receipts. It then checks deposit visibility across the selected lanes in parallel. Each payload needs enough visible rows to decode. The tool reports skipped lanes in `bundles_skipped` and excludes their bytes from wire totals. A failed run can leave funds at those addresses. The separate EVM gas charges and any declared bounty are outside the deposit.

## Reading the result

- `txs_submitted` counts matching raw transaction acknowledgements or enough acknowledged symbols to meet the coding threshold. `submission_tps` uses only the submission intervals.
- `txs_executed` counts successful receipts matching the hash of the signed EVM payload. `execution_tps` divides this count by wall time including preparation, any funding, submission and receipt polling. This measures the full client workflow.
- `funding_txs`, `funding_wei` and `funding_wire_bytes` describe acknowledged deposit transfers. They are separate from payload counts and `total_wire_bytes`, which measures encoded transactions or bundles without JSON-RPC overhead.
- `txs_reverted`, `txs_timed_out` and `receipt_errors` distinguish unsuccessful execution, missing receipts and invalid or failed RPC observations. The default wait is 10 seconds per receipt batch, adjustable with `--receipt-timeout-ms`. A failed or incomplete run exits nonzero and reports `stop_reason`.
