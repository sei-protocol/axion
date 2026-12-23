//go:build g2

package main

import (
	"github.com/ethereum/go-ethereum/common"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/p2p"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
)

type (
	genesisAccount = config.EVMGenesisAccount
	autobahnFile   = config.AutobahnFileConfig
)

func newAutobahnFile(fc config.AutobahnFileConfig, alloc map[common.Address]genesisAccount) *autobahnFile {
	fc.MaxTxsPerBlock = 5_000
	fc.EVMChainID = chainID
	fc.EVMAlloc = utils.Some(alloc)
	return &fc
}

// g2 permits a committee without evm_alloc.
func validateAutobahn(fc *autobahnFile) error { return fc.Validate() }

func nodeKey(key ed25519.SecretKey) p2p.NodePublicKey {
	return p2p.NodeSecretKey(key).Public()
}

func genesisAlloc(fc *autobahnFile) map[common.Address]evmonly.GenesisAccount {
	return fc.EVMGenesisAlloc().Or(nil)
}

func newGovRegistry(params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) precompiles.Registry {
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis)
}

func loadReceipt(receipts *evmonly.MemoryReceiptStore, hash common.Hash) (storedReceipt, error) {
	r, err := receipts.GetReceipt(sdk.Context{}, hash)
	if err != nil {
		return storedReceipt{}, err
	}
	return storedReceipt{
		BlockNumber:       r.BlockNumber,
		Status:            r.Status,
		GasUsed:           r.GasUsed,
		CumulativeGasUsed: r.CumulativeGasUsed,
		TransactionIndex:  r.TransactionIndex,
	}, nil
}
