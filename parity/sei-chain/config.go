//go:build !g2

package main

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/sei-protocol/sei-chain/giga/evmonly"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
)

func missingAlloc(fc *config.AutobahnFileConfig) bool { return len(fc.EVMAlloc) == 0 }

func nodeKey(key ed25519.SecretKey) atypes.NodePublicKey {
	return atypes.NodeSecretKeyFromED25519(key).Public()
}

func setAlloc(fc *config.AutobahnFileConfig, alloc map[common.Address]config.EVMGenesisAccount) {
	fc.EVMAlloc = alloc
}

func genesisAlloc(fc *config.AutobahnFileConfig) map[common.Address]evmonly.GenesisAccount {
	return fc.EVMGenesisAlloc()
}
