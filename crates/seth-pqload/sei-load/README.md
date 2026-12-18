# Benchmark the pinned sei-load workloads with PQ authorization

Build the adapter with a local sei-load clone containing
[the gt0 image commit](https://github.com/sei-protocol/sei-load/commit/bb241618213467ec5e11651a9510977d60755850):

```sh
cargo build --release --locked -p seth-pqload --features pq
PQLOAD_TEST_VECTORS="$PWD/pqload-vectors.txt" \
  bash crates/seth-pqload/sei-load/build.sh ../sei-load "$PWD/seiload-pq-build"
PQLOAD_TEST_VECTORS="$PWD/pqload-vectors.txt" \
  cargo test --locked -p seth-pqload --features pq
```

The build copies the pinned source into a new directory and adds only the
authorization hook, the bytes sent to the same RPC method, and the resulting
hash for the receipt tracker. It does not rebuild either workload or the
sender. The Go test passes a fixed-seed stream from the native transfer and
CLOB-uniform generators through both the native EIP-1559 signer and the PQ
adapter. Mocked chain quotes and a test clock make the vectors reproducible,
including sei-load's wall-clock transfer value. The fixtures contain the first
64 pairs per workload plus the first example of any later CLOB operation. The
Rust test checks every pair against Seth's engine stand-in, the raw transaction
hash used for receipt tracking, and the Rust genesis key.

Generate genesis accounts with `seth-pqload net --auth mldsa65 --account-seed
SEED --account-shards 40` and the usual network options. With a seed,
`--accounts` means accounts per shard: 40,000 for transfers or 10,000 for CLOB.
Both halves are prefunded; only the odd-index senders of the shared,
non-disjoint pool need bindings. The seed and shard count must match the
profile and shard flags. Deploy sei-load's CLOBv1 through the classical setup
path and pass its address in the CLOB profile.

For each shard, pass the original sei-load config and arguments:

```sh
target/release/seth-pqload sei-load "$PWD/seiload-pq-build/seiload-pq" \
  --config /path/to/profile.json --account-shard 0
```

Use the same profile and overrides as the classical run, including the shard
committee, start time, rate schedule, receipt proxy, queue limits and receipt
fetch workers. Use one profile on both builds rather than translating these
settings into the standalone legacy `seth-pqload run` presets.

The PQ wire type is SIP-5 `0x70`; at execution it is the same EIP-1559 body
with only the exact SIP-5 surcharge added to the gas limit. Measure inclusion
and total gas from executed blocks; for execution-only gas, subtract the
charged SIP-5 intrinsic surcharge for each included PQ transaction, not from
attempted or accepted transactions. The non-batched ML-DSA-65 adapter charges
135,476 gas per transaction.
