//go:build g2

package main

import chainparams "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"

func validatorMethods(*chainparams.Staking) (string, string) { return "", "" }
