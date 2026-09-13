# Seth

Seth is a Rust EVM-only Sei client. It is being built from the Sei protocol
specification so that an independent implementation can reproduce the
consensus-critical encodings and hashes.

Seth follows a spec-first rule: it implements what the specification text says,
not undocumented behavior copied from `sei-chain`. If the text is insufficient
to determine consensus bytes, the gap belongs in the specs repository as an
`OPEN` item before Seth guesses at an implementation.

## Layout

- `crates/seth-crypto`: Chapter 01 cryptography and encoding primitives.
- `crates/seth-types`: Chapter 02 data structures and deterministic hashes.
- `crates/seth-conformance`: the vector conformance integration test.
- `scripts/conformance.sh`: convenient vector test entry point.

The specs repository is not a submodule. Set `SPECS_DIR` to override its
location; the default is `../specs` beside this repository.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
SPECS_DIR=../specs ./scripts/conformance.sh
```
