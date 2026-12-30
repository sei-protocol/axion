# Reward validation

Run these checks from the Axion workspace. Use the normal build prerequisites
and a fresh genesis for each [fee build](configuration.md#fee-accounting).

## Accounting and recovery

```sh
cargo test --locked -p axion-giga --lib signed_participation_pays_once_after_replay_and_pipelining
cargo test --locked -p axion-pipeline --lib snapshot_preserves_open_votes_and_the_pending_reward_pool
```

The first test derives charges from receipts for three reverting transactions
with odd tips. It checks the DAO, collector, pending pool, reward escrow and
operator after every road, including a scheduled release, missed duties and
rounding. It reloads state before early, mature and repeated withdrawals,
then compares app hashes and final state across four execution engines.

The second test closes and reopens a Redb checkpoint and independently
imports a signed snapshot into a fresh store after the source epoch closes.
Both contain a finalized app vote, an open commit and a funded pool. Two
copies of an app vote arrive on the last eligible road. The restarted,
snapshot-restored and uninterrupted chains must agree on counters, every
subsequent app hash and the final 3/8 validator and 5/8 DAO split.

To exercise both compiled validators, run

```sh
for mode in legacy-fees weighted-fees; do
  cargo test --locked -p axion-follow --features "$mode" --test cli --test devnet -- \
    version_reports_feature_gate fee_build_accepts_only_compatible_genesis \
    a_validator_observes_the_latency_of_its_lane_blocks || exit 1
done
cargo test --locked -p axion-follow --features legacy-fees,weighted-fees --test cli -- \
  version_reports_feature_gate genesis_validate_and_hash fee_build_accepts_only_compatible_genesis
```

Each build checks the version, accepted genesis hashes and rejection of
incompatible snapshot imports before store creation. A one-validator network
sends 2,000 wei directly to the collector with a one-wei tip per gas. After
settlement, the test checks the DAO, both escrows and the collector against
the receipt. The legacy sweep splits the deposit along with tips. Weighted
accounting leaves the deposit untouched. With both features, the CLI must
report the conflict while still accepting a network without distribution.

## Evidence size and cost

```sh
cargo test --locked --release -p axion-p2p --features pq --test reward_cost -- --ignored --nocapture
```

This measures Ed25519 before installing PQ keys, then ML-DSA-65, ML-DSA-44,
ML-DSA-87 and SLH-DSA-SHAKE-192f. Omit `--features pq` for Ed25519 alone. One sample
pairs a commit vote with an app vote from one signer. Each commit header
includes one nonempty range per validator. Road numbers start at 10,000.
The fixture holds varint widths constant and discards one warm-up pair.

- `commit_bytes` and `app_bytes` count encoded records. `lane_payload_bytes`
  includes their protobuf framing. `committee_payload_bytes` assumes one
  pair per member and excludes duplicates, transport and other block data.
- `bind_encode_pair_us` measures the two extra genesis signatures and
  record encoding. Consensus already produced the original signatures.
- `decode_verify_pair_us` covers canonical decoding and both signatures per
  record. Every sample uses new votes to avoid PQ verification cache hits.
  Timings are mean elapsed microseconds per pair, with 128 measured pairs
  per case and 16 for SLH-DSA. Run on an idle host for comparisons.

## First inclusion

```sh
cargo test --locked --release -p axion-validator --lib reward_inclusion_delay -- --ignored --nocapture
cargo test --locked --release -p axion-validator --features pq --lib reward_inclusion_delay -- --ignored --nocapture
```

Four validators use in-memory links, persistent consensus state, a 100 ms
road interval, a stub executor and no user traffic. After eight warm-up
roads, the follower observes 32 source roads and eight more for delivery.
The harness offers one extra copy of each available record to the next
validator one road after its source. The PQ run defaults to ML-DSA-65 (set
`AXION_PQ_SCHEME=mldsa44|mldsa65|mldsa87|shake192f` to measure another scheme).

For each source, signer and duty, delay is the first committed inclusion
road minus the source road. Percentiles include deliveries after the
four-road grace period. The denominator is 128 opportunities per duty.
A missing vote has no recorded delay. It may never have been signed,
since finality only requires a quorum. The harness reports the number
offered to relays and the number admitted, additional commit views,
duplicates and raw record bytes. Delivery alone does not imply that a
commit view earned quorum or a validator was paid.

These local measurements have no timing pass criteria. Use representative
traffic, execution and network conditions before selecting a grace period.
