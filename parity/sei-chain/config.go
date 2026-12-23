//go:build !g2

package main

import (
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/holiman/uint256"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/distribution"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	"github.com/sei-protocol/sei-chain/sei-tendermint/types"
)

type genesisAccount = types.EVMGenesisAccount

// autobahnFile is a fixture autobahn.json: a node's autobahn config with the
// evm_chain_id and evm_alloc that the node reads from genesis.json.
type autobahnFile struct {
	config.AutobahnFileConfig
	EVMChainID uint64                            `json:"evm_chain_id"`
	EVMAlloc   map[common.Address]genesisAccount `json:"evm_alloc,omitempty"`
}

func newAutobahnFile(fc config.AutobahnFileConfig, alloc map[common.Address]genesisAccount) *autobahnFile {
	return &autobahnFile{AutobahnFileConfig: fc, EVMChainID: chainID, EVMAlloc: alloc}
}

// validateAutobahn refuses fc as a node refuses its autobahn config or genesis.
func validateAutobahn(fc *autobahnFile) error {
	if err := fc.Validate(); err != nil {
		return err
	}
	if fc.EVMChainID == 0 {
		return errors.New("evm_chain_id must be set")
	}
	if len(fc.EVMAlloc) == 0 {
		return errors.New("autobahn config sets no evm_alloc")
	}
	return nil
}

func nodeKey(key ed25519.SecretKey) atypes.NodePublicKey {
	return atypes.NodeSecretKeyFromED25519(key).Public()
}

// genesisAlloc is sei-tendermint/node's evmGenesisAlloc.
func genesisAlloc(fc *autobahnFile) map[common.Address]evmonly.GenesisAccount {
	accounts := make(map[common.Address]evmonly.GenesisAccount, len(fc.EVMAlloc))
	for addr, account := range fc.EVMAlloc {
		genesis := evmonly.GenesisAccount{Nonce: uint64(account.Nonce), Code: account.Code, Storage: account.Storage}
		if balance, ok := account.Balance.Get(); ok {
			genesis.Balance = new(uint256.Int).Set((*uint256.Int)(&balance))
		}
		accounts[addr] = genesis
	}
	return accounts
}

func newGovRegistry(params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) precompiles.Registry {
	// The staking fixture has no distribution, and no consensus genesis to write at the first block.
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis, utils.None[distribution.Genesis](), nil)
}

func loadReceipt(receipts *evmonly.MemoryReceiptStore, hash common.Hash) (storedReceipt, error) {
	found, err := receipts.GetReceipt(sdk.Context{}, hash)
	if err != nil {
		return storedReceipt{}, err
	}
	r, ok := found.Get()
	if !ok {
		return storedReceipt{}, errors.New("not found")
	}
	status := uint32(0)
	if r.Receipt.Succeeded() {
		status = 1
	}
	return storedReceipt{
		BlockNumber:       r.BlockNumber,
		Status:            status,
		GasUsed:           r.Receipt.GasUsed(),
		CumulativeGasUsed: r.CumulativeGasUsed,
		TransactionIndex:  r.TransactionIndex,
	}, nil
}
