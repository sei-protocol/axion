//go:build !g2

package main

import (
	"errors"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/holiman/uint256"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/distribution"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	chainparams "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	jsonutil "github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/json"
	"github.com/sei-protocol/sei-chain/sei-tendermint/types"
)

type (
	genesisAccount    = types.EVMGenesisAccount
	autobahnValidator = types.AutobahnGenesisValidator
	evmGovernance     = types.EVMGovernance
	evmStaking        = types.EVMStaking
	evmGenesisStake   = types.EVMGenesisStake
)

func newEVMGovernanceParams(p gov.Params) types.EVMGovernanceParams {
	return types.NewEVMGovernanceParams(p)
}

func newEVMStakingParams(p chainparams.Staking) types.EVMStakingParams {
	return types.NewEVMStakingParams(p)
}

func newAutobahnValidator(name string, i int, voter common.Address, stake evmGenesisStake) autobahnValidator {
	return autobahnValidator{
		ValidatorKey: atypes.SecretKeyFromED25519(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/validator/%d", name, i)))).Public(),
		EVMVoter:     utils.Some(voter),
		EVMStake:     utils.Some(stake),
	}
}

// autobahnFile is a fixture autobahn genesis object.
type autobahnFile struct {
	types.AutobahnParams
	EVMChainID uint64 `json:"evm_chain_id"`
}

func newAutobahnFile(validators []autobahnValidator, governance utils.Option[evmGovernance], stakingCfg utils.Option[evmStaking], alloc map[common.Address]genesisAccount) *autobahnFile {
	return &autobahnFile{
		AutobahnParams: types.AutobahnParams{
			EVMChainID:    utils.Some(jsonutil.Uint64(chainID)),
			EVMAlloc:      alloc,
			Validators:    validators,
			EVMGovernance: governance,
			EVMStaking:    stakingCfg,
		},
		EVMChainID: chainID,
	}
}

// validateAutobahn refuses fc as a node refuses its autobahn genesis.
func validateAutobahn(fc *autobahnFile) error {
	if fc.EVMChainID == 0 {
		return errors.New("evm_chain_id must be set")
	}
	fc.AutobahnParams.EVMChainID = utils.Some(jsonutil.Uint64(fc.EVMChainID))
	if err := fc.AutobahnParams.Validate(); err != nil {
		return err
	}
	if len(fc.EVMAlloc) == 0 {
		return errors.New("autobahn config sets no evm_alloc")
	}
	return nil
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
