# Benchmark the pinned sei-load workloads with PQ authorization

Build the adapter with Go 1.27.5 (for `crypto/mldsa`) and a local sei-load clone containing
[the gt0 image commit](https://github.com/sei-protocol/sei-load/commit/bb241618213467ec5e11651a9510977d60755850):

```sh
cargo build --release --locked -p seth-pqload --features pq
bash crates/seth-pqload/sei-load/build.sh ../sei-load "$PWD/seiload-pq-build"
cargo test --locked -p seth-pqload --features pq
```

The build copies the pinned source into a new directory. Neither workload
changes. The adapter signs with PQ authorization, sends the resulting bytes
to the same RPC method, and tracks receipts by wire hash. The Go test passes
a fixed-seed stream from the native transfer and
CLOB-uniform generators through both the native EIP-1559 signer and the PQ
adapter. Mocked chain quotes and a test clock make the vectors reproducible,
including sei-load's wall-clock transfer value. The fixtures contain the first
64 pairs per workload plus the first example of any later CLOB operation. The
Rust test checks every pair against Seth's engine stand-in, the raw transaction
hash used for receipt tracking, and the Rust genesis key. The adapter build
always regenerates and compares the ML-DSA-65, ML-DSA-44 and chapter 05 batch
fixtures. For an intentional update, review the corresponding
`generated-parity-*.txt` file in the build directory before replacing a
fixture.
The RPC test submits through the real sharded sender in single and batch mode
and matches receipts keyed by the hash of the received wire payload. The
unsigned body remains the source of the nonce for queueing and reconciliation;
reoffers reuse the signed envelope.

Generate genesis accounts with `seth-pqload net --auth mldsa44 --account-seed
SEED --account-shards 40` and the usual network options. With a seed,
`--accounts` means accounts per shard: 40,000 for transfers or 10,000 for CLOB.
Both halves are prefunded; only the odd-index senders of the shared,
non-disjoint pool need bindings. The seed and shard count must match the
profile and shard flags. Before starting, each live adapter checks the first
and last senders' selected PQ bindings and key hashes at their owner validators.
Deploy sei-load's CLOBv1 through the classical setup path and pass its
address in the CLOB profile. Preflight compares the deployed bytecode to
the pinned CLOBv1 runtime on those same validators.

The 40 × 40,000-account ML-DSA-65 genesis still needs about 7.08 GB of disk
space. Regenerating it in place needs room for both the current file and its
replacement until the rename (about 14 GB total). The writer emits registry
words in chunks instead of retaining them all
in memory; this does not change the node's memory needs when loading genesis.

The signer derives the key per signature instead of keeping an expanded key
for every sender (~1.8 GB for 20,000 senders at ~90 KB/key). On the test host
with Go 1.27.5, ML-DSA-65 key derivation took ~206 µs and allocated ~197 KB
per call; signing took ~547 µs and allocated ~3.5 KB per call. The existing
signing semaphore bounds concurrent key derivations by `GOMAXPROCS`. Those
figures exclude queue and receipt memory and are not a loader pod sizing
measurement; check CPU, GC and peak RSS with the actual profile before sizing.

For each shard, pass the original sei-load config and arguments:

```sh
target/release/seth-pqload sei-load "$PWD/seiload-pq-build/seiload-pq" \
  --auth mldsa44 --config /path/to/profile.json --account-shard 0
```

Use the same profile and overrides as the classical run, including the shard
committee, start time, rate schedule, receipt proxy, queue limits and receipt
fetch workers. Use one profile on both builds rather than translating these
settings into the standalone legacy `seth-pqload run` presets.

Without protocol batching the wire type is `0x70`. To run **chapter 05
batching (0x74)**, add `--pq-batch-size N` after `--auth`, for a maximum of
2–16 already queued consecutive nonces from a tracked sender. A sender with
only one queued transaction still uses `0x70`. This option is distinct from
sei-load's JSON-RPC batching; each protocol batch is one submission and its
members are tracked individually.

At execution, the EIP-1559 body has only the exact PQ surcharge added to the
gas limit. Measure inclusion
and total gas from executed blocks; for execution-only gas, subtract the
charged SIP-5 intrinsic surcharge for each included PQ transaction, not from
attempted or accepted transactions. Non-batched ML-DSA-44 charges 81,236 gas
per transaction and ML-DSA-65 charges 135,460.
