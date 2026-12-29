//go:build !g2

package main

import (
	"context"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/distribution"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	sdk "github.com/sei-protocol/sei-chain/sei-cosmos/types"
	abevm "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/evm"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	jsonutil "github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/json"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/tcp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/types"
)

type (
	genesisAccount  = types.EVMGenesisAccount
	evmGovernance   = types.EVMGovernance
	evmStaking      = types.EVMStaking
	evmGenesisStake = types.EVMGenesisStake
)

var (
	newEVMGovernanceParams = types.NewEVMGovernanceParams
	newEVMStakingParams    = types.NewEVMStakingParams
)

// autobahnValidator is a fixture validator entry: a node's P2P validator entry
// with the evm_voter and evm_stake that the node reads from genesis.json.
type autobahnValidator struct {
	config.AutobahnValidator
	EVMVoter utils.Option[common.Address]  `json:"evm_voter,omitzero"`
	EVMStake utils.Option[evmGenesisStake] `json:"evm_stake,omitzero"`
}

func newAutobahnValidator(
	validatorKey atypes.PublicKey,
	nodeSecretKey ed25519.SecretKey,
	addr tcp.HostPort,
	voter common.Address,
	stake evmGenesisStake,
) autobahnValidator {
	return autobahnValidator{
		AutobahnValidator: config.AutobahnValidator{
			ValidatorKey: validatorKey,
			NodeKey:      nodeKey(nodeSecretKey),
			Address:      addr,
		},
		EVMVoter: utils.Some(voter),
		EVMStake: utils.Some(stake),
	}
}

// autobahnFile is a fixture autobahn.json: a node's autobahn config with the
// genesis fields that the node reads from genesis.json.
type autobahnFile struct {
	config.AutobahnFileConfig
	EVMChainID      uint64                              `json:"evm_chain_id"`
	EVMAlloc        map[common.Address]genesisAccount   `json:"evm_alloc,omitempty"`
	Validators      []autobahnValidator                 `json:"validators"`
	EVMGovernance   utils.Option[evmGovernance]         `json:"evm_governance,omitzero"`
	EVMStaking      utils.Option[evmStaking]            `json:"evm_staking,omitzero"`
	EVMDistribution utils.Option[types.EVMDistribution] `json:"evm_distribution,omitzero"`
}

func newAutobahnFile(
	fc config.AutobahnFileConfig,
	validators []autobahnValidator,
	governance utils.Option[evmGovernance],
	stakingCfg utils.Option[evmStaking],
	alloc map[common.Address]genesisAccount,
) *autobahnFile {
	return &autobahnFile{
		AutobahnFileConfig: fc,
		EVMChainID:         chainID,
		EVMAlloc:           alloc,
		Validators:         validators,
		EVMGovernance:      governance,
		EVMStaking:         stakingCfg,
	}
}

// validateAutobahn refuses fc as a node refuses its autobahn config or genesis.
// The non-empty evm_alloc check mirrors the unexported evmOnlyGenesisAlloc in
// sei-chain's sei-tendermint/node/public.go; keep it in sync if sei-chain
// changes that startup check.
func validateAutobahn(fc *autobahnFile) error {
	nodeCfg := fc.AutobahnFileConfig
	nodeCfg.Validators = make([]config.AutobahnValidator, len(fc.Validators))
	genesisValidators := make([]types.AutobahnGenesisValidator, len(fc.Validators))
	for i, v := range fc.Validators {
		nodeCfg.Validators[i] = v.AutobahnValidator
		genesisValidators[i] = types.AutobahnGenesisValidator{
			ValidatorKey: v.ValidatorKey,
			EVMVoter:     v.EVMVoter,
			EVMStake:     v.EVMStake,
		}
	}
	if err := nodeCfg.Validate(); err != nil {
		return err
	}
	if len(fc.EVMAlloc) == 0 {
		return errors.New("autobahn config sets no evm_alloc")
	}
	params := types.AutobahnParams{
		EVMChainID:      utils.Some(jsonutil.Uint64(fc.EVMChainID)),
		EVMAlloc:        fc.EVMAlloc,
		Validators:      genesisValidators,
		EVMGovernance:   fc.EVMGovernance,
		EVMStaking:      fc.EVMStaking,
		EVMDistribution: fc.EVMDistribution,
	}
	return params.Validate()
}

// dropsInvalidTxs says whether a committed block drops the transactions that
// are not valid instead of being invalid itself.
const dropsInvalidTxs = true

// executeCommitted executes a block as a node executes a committed one: the
// Autobahn executor drops what does not parse, and the app what the block's
// fork does not admit.
func executeCommitted(ctx context.Context, executor *evmonly.Executor, req evmonly.BlockRequest) (*evmonly.BlockResult, error) {
	txs, _ := abevm.NewSigner(ethtypes.LatestSignerForChainID(req.Context.ChainID), 0, 1).ParseValidTxs(req.Txs)
	prepared, _, err := executor.PrepareDecodedBlock(ctx, req.Context, txs)
	if err != nil {
		return nil, err
	}
	prepared.TxsOrdered = req.TxsOrdered
	result, err := executor.ExecutePreparedBlock(ctx, prepared)
	if err != nil {
		return nil, err
	}
	if err := executor.AwaitCommits(); err != nil {
		result.Release()
		return nil, err
	}
	return result, nil
}

func nodeKey(key ed25519.SecretKey) atypes.NodePublicKey {
	return atypes.NodeSecretKeyFromED25519(key).Public()
}

// genesisAlloc copies the unexported evmGenesisAlloc in sei-chain's
// sei-tendermint/node/public.go because sei-chain does not export it; keep the
// EVMGenesisAccount-to-evmonly.GenesisAccount field mapping (Nonce, Code,
// Storage, Balance) in sync with that file.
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

func newGovRegistry(fc *autobahnFile, params gov.Params, startingID uint64, electorate gov.GenesisElectorate,
	upgrades evmonlyapp.GovUpgrades, genesis utils.Option[staking.Genesis],
) (precompiles.Registry, error) {
	rewards := utils.None[distribution.Genesis]()
	if d, ok := fc.EVMDistribution.Get(); ok {
		// As in sei-tendermint/node's evmOnlyDistributionGenesis. The
		// AutobahnParams validation above already requires evm_staking.
		g := distribution.Genesis{Params: d.Params()}
		for _, p := range d.TokenReleaseSchedule {
			start, end, err := p.UnixNano()
			if err != nil {
				return nil, err
			}
			g.ReleaseSchedule = append(g.ReleaseSchedule, distribution.ReleasePeriod{
				StartTime: start, EndTime: end, Amount: (*uint256.Int)(&p.Amount).ToBig(),
			})
		}
		if err := g.Validate(); err != nil {
			return nil, err
		}
		rewards = utils.Some(g)
	}
	def := atypes.DefaultEpochParams()
	epochParams, err := atypes.EpochParamsBuilder{
		EpochLength:   def.EpochLength(),
		ViewTimeout:   def.ViewTimeout(),
		RoadInterval:  def.RoadInterval(),
		LaneRangeCap:  def.LaneRangeCap(),
		LaneBufferCap: def.LaneBufferCap(),
		MaxGas:        30_000_000,
		MaxGasWanted:  def.MaxGasWanted(),
		MaxTxs:        def.MaxTxs(),
	}.Build()
	if err != nil {
		return nil, err
	}
	return evmonlyapp.NewGovRegistry(params, startingID, electorate, upgrades, genesis, rewards, epochParams), nil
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
