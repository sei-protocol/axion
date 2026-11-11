# sei-chain parity

Checks that Seth and sei-chain's `giga/evmonly` executor produce the same
result for the same block and pre-state: block validity, gas used, every
receipt field, and the full post-state.

`sei-chain/` is a Go runner that executes the specs execution vectors and
seeded random blocks through sei-chain and writes each case with its output.
`seth/` runs the same cases through `seth-executor`, once with each engine, and
prints every field that differs. Blocks are given already ordered, so canonical ordering is not
compared.

```sh
SPECS_DIR=../specs parity/run.sh ../sei-chain [seed] [count]
```

The runner is copied into the sei-chain checkout and built against its
`go.mod`, so any sei-chain commit can be checked without changing sei-chain.
The `sei-chain parity` workflow runs nightly against sei-chain `main` and can
be started by hand with another branch, tag or commit.
