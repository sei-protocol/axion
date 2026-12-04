// Prints x/staking's share math for seeded random validators, the vectors in
// crates/seth-gov/tests/testdata/staking_share_math.json. Run from a sei-chain
// checkout as parity/run.sh copies this directory: go run ./sei-tendermint/internal/_seth_parity/sharemath
package main

import (
	"encoding/json"
	"math/big"
	"math/rand"
	"os"

	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	stakingtypes "github.com/sei-protocol/sei-chain/sei-cosmos/x/staking/types"
)

type vector struct {
	Tokens          string `json:"tokens"`
	DelegatorShares string `json:"delegatorShares"`
	Amount          string `json:"amount"`
	SharesOut       string `json:"sharesFromTokens"`
	Shares          string `json:"shares"`
	TokensOut       string `json:"tokensFromShares"`
}

func main() {
	rng := rand.New(rand.NewSource(7))
	random := func(bits int) *big.Int {
		v := new(big.Int).Rand(rng, new(big.Int).Lsh(big.NewInt(1), uint(rng.Intn(bits)+1)))
		return v.Add(v, big.NewInt(1))
	}
	var out []vector
	for range 500 {
		tokens, delShares := random(100), random(160)
		sv := stakingtypes.Validator{Tokens: sdk.NewIntFromBigInt(tokens), DelegatorShares: sdk.NewDecFromBigIntWithPrec(delShares, sdk.Precision)}
		amount := random(100)
		got, err := sv.SharesFromTokens(sdk.NewIntFromBigInt(amount))
		if err != nil {
			panic(err)
		}
		shares := new(big.Int).Rand(rng, delShares)
		tok := sv.TokensFromShares(sdk.NewDecFromBigIntWithPrec(shares, sdk.Precision))
		out = append(out, vector{tokens.String(), delShares.String(), amount.String(), got.BigInt().String(), shares.String(), tok.BigInt().String()})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
