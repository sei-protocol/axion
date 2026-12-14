//go:build g2

package main

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/p2p"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
)

// g2 permits a committee without evm_alloc.
func missingAlloc(*config.AutobahnFileConfig) bool { return false }

func nodeKey(key ed25519.SecretKey) p2p.NodePublicKey {
	return p2p.NodeSecretKey(key).Public()
}

func setAlloc(fc *config.AutobahnFileConfig, alloc map[common.Address]config.EVMGenesisAccount) {
	fc.EVMAlloc = utils.Some(alloc)
}

func genesisAlloc(fc *config.AutobahnFileConfig) map[common.Address]evmonly.GenesisAccount {
	return fc.EVMGenesisAlloc().Or(nil)
}

func newGovRegistry(params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) precompiles.Registry {
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis)
}
