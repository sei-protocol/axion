// Builds only when sei-chain has the staking API that stakingcalls uses.
// parity/run.sh skips the staking calls when this fails to build on that API.
package main

import "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"

var _ = precompiles.BlockContext{}.ClosingEpoch

func main() {}
