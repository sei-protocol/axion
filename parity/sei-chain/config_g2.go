//go:build g2

package main

import (
	"context"

	"github.com/ethereum/go-ethereum/common"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/p2p"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/tcp"
)

type (
	genesisAccount    = config.EVMGenesisAccount
	evmGovernance     = config.EVMGovernance
	evmStaking        = config.EVMStaking
	evmGenesisStake   = config.EVMGenesisStake
	autobahnValidator = config.AutobahnValidator
	autobahnFile      = config.AutobahnFileConfig
)

var (
	newEVMGovernanceParams = config.NewEVMGovernanceParams
	newEVMStakingParams    = config.NewEVMStakingParams
)

func newAutobahnValidator(
	validatorKey atypes.PublicKey,
	nodeSecretKey ed25519.SecretKey,
	addr tcp.HostPort,
	voter common.Address,
	stake evmGenesisStake,
) autobahnValidator {
	return config.AutobahnValidator{
		ValidatorKey: validatorKey,
		NodeKey:      nodeKey(nodeSecretKey),
		Address:      addr,
		EVMVoter:     utils.Some(voter),
		EVMStake:     utils.Some(stake),
	}
}

func newAutobahnFile(
	fc config.AutobahnFileConfig,
	validators []autobahnValidator,
	governance utils.Option[evmGovernance],
	stakingCfg utils.Option[evmStaking],
	alloc map[common.Address]genesisAccount,
) *autobahnFile {
	fc.MaxTxsPerBlock = 5_000
	fc.EVMChainID = chainID
	fc.Validators = validators
	fc.EVMGovernance = governance
	fc.EVMStaking = stakingCfg
	fc.EVMAlloc = utils.Some(alloc)
	return &fc
}

// g2 permits a committee without evm_alloc.
func validateAutobahn(fc *autobahnFile) error { return fc.Validate() }

const dropsInvalidTxs = false

func executeCommitted(ctx context.Context, executor *evmonly.Executor, req evmonly.BlockRequest) (*evmonly.BlockResult, error) {
	return executor.ExecuteBlock(ctx, req)
}

func nodeKey(key ed25519.SecretKey) p2p.NodePublicKey {
	return p2p.NodeSecretKey(key).Public()
}

func genesisAlloc(fc *autobahnFile) map[common.Address]evmonly.GenesisAccount {
	return fc.EVMGenesisAlloc().Or(nil)
}

func newGovRegistry(_ *autobahnFile, params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) (precompiles.Registry, error) {
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis), nil
}

// g2 has no distribution precompile.
func configureDistribution(*autobahnFile, int, uint64, []stakingAccount, common.Address) *distributionCase {
	return nil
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
