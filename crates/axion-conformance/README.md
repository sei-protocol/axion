# Refresh chapter 05 vectors

With `SPECS_DIR` set to the checkout containing the input vector documents, run:

```sh
mkdir /path/to/new-vector-output
PQ_VECTOR_OUTPUT_DIR=/path/to/new-vector-output \
  cargo test --locked -p axion-conformance --features pq --test vectors -- --nocapture
```

`emit_pq_genesis_vectors` writes the addresses, batches, blocks, registry,
transactions and validators files. Compare the `cases` arrays as JSON;
formatting and object key order may differ. The command never overwrites a
file. Conformance still checks the original vectors, including on all four
block execution engines.

The emitter uses the existing case inputs as fixtures, not as a recipe to
recreate signed transaction bytes. Validator messages are recomputed and the
existing public keys and signatures verified. For blocks it executes the
cut, recomputes receipts and the balances and nonces of the listed accounts,
and checks the rejection hashes and removal count. It retains the detailed
ordering trace (including per-transaction signature checks and authentication
budget) from the fixture because the executor does not expose it. The specs
reference checker covers those trace fields. Relay policy cases are
illustrative; emitting them does not activate relay execution.
