//go:build g2

package main

import (
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	chainparams "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/p2p"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	jsonutil "github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/json"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/tcp"
)

type (
	genesisAccount    = config.EVMGenesisAccount
	autobahnValidator = config.AutobahnValidator
	evmGovernance     = config.EVMGovernance
	evmStaking        = config.EVMStaking
	evmGenesisStake   = config.EVMGenesisStake
	autobahnFile      = config.AutobahnFileConfig
)

func newEVMGovernanceParams(p gov.Params) config.EVMGovernanceParams {
	return config.NewEVMGovernanceParams(p)
}

func newEVMStakingParams(p chainparams.Staking) config.EVMStakingParams {
	return config.NewEVMStakingParams(p)
}

func newAutobahnValidator(name string, i int, voter common.Address, stake evmGenesisStake) autobahnValidator {
	host, err := tcp.ParseHostPort(fmt.Sprintf("localhost:%d", 26660+i))
	if err != nil {
		panic(err)
	}
	return autobahnValidator{
		ValidatorKey: atypes.SecretKeyFromED25519(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/validator/%d", name, i)))).Public(),
		NodeKey:      p2p.NodeSecretKey(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/node/%d", name, i)))).Public(),
		Address:      host,
		EVMVoter:     utils.Some(voter),
		EVMStake:     utils.Some(stake),
	}
}

func newAutobahnFile(validators []autobahnValidator, governance utils.Option[evmGovernance], stakingCfg utils.Option[evmStaking], alloc map[common.Address]genesisAccount) *autobahnFile {
	return &config.AutobahnFileConfig{
		PersistentStateDir: "/tmp/axion-parity",
		DialInterval:       jsonutil.Duration(10 * time.Second),
		MaxTxsPerBlock:     5_000,
		EVMChainID:         chainID,
		EVMAlloc:           utils.Some(alloc),
		Validators:         validators,
		EVMGovernance:      governance,
		EVMStaking:         stakingCfg,
	}
}

// g2 permits a committee without evm_alloc.
func validateAutobahn(fc *autobahnFile) error { return fc.Validate() }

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
