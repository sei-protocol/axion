//go:build !g2

package main

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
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

func newGovRegistry(params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) precompiles.Registry {
	// The staking fixture has no consensus genesis to write at the first block.
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis, nil)
}
