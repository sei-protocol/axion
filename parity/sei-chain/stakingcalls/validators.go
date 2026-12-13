//go:build !g2

package main

import (
	chainparams "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
)

func validatorMethods(params *chainparams.Staking) (string, string) {
	params.CreateValidatorEnabled = true
	return staking.CreateValidatorMethod, staking.EditValidatorMethod
}
