package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"

	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	jsonutil "github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/json"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/tcp"
)

const (
	stakingStart        = 1_700_000_000
	stakingBlockSeconds = 600
)

var seiWei = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)

func sei(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), seiWei) }

func hexAmount(v *big.Int) hexutil.U256 { return hexutil.U256(*uint256.MustFromBig(v)) }

// loadAutobahn reads an autobahn.json as a node does before it starts.
func loadAutobahn(text string) (*autobahnFile, error) {
	var fc autobahnFile
	if err := json.Unmarshal([]byte(text), &fc); err != nil {
		return nil, err
	}
	if err := validateAutobahn(&fc); err != nil {
		return nil, err
	}
	return &fc, nil
}

// customPrecompiles builds the fixture registry with equal voter weights
// and staking when fc sets evm_staking.
func customPrecompiles(fc *autobahnFile) (precompiles.Registry, error) {
	governance, ok := fc.EVMGovernance.Get()
	if !ok {
		return nil, errors.New("no evm_governance")
	}
	params, err := governance.Params.Gov()
	if err != nil {
		return nil, err
	}
	electorate := gov.GenesisElectorate{}
	keys := map[atypes.PublicKey]bool{}
	for i, v := range fc.Validators {
		if keys[v.ValidatorKey] {
			return nil, fmt.Errorf("duplicate public key %s", v.ValidatorKey)
		}
		keys[v.ValidatorKey] = true
		voter, ok := v.EVMVoter.Get()
		if !ok {
			return nil, fmt.Errorf("validator %d is missing evm_voter", i)
		}
		electorate[voter] = big.NewInt(1)
	}
	genesis, err := stakingGenesis(fc)
	if err != nil {
		return nil, err
	}
	return newGovRegistry(fc, params, governance.StartingProposalID, electorate,
		evmonlyapp.GovUpgrades{Applied: governance.AppliedUpgrades}, genesis)
}

// stakingGenesis is sei-tendermint/node's evmOnlyStakingGenesis.
func stakingGenesis(fc *autobahnFile) (utils.Option[staking.Genesis], error) {
	stakingConfig, ok := fc.EVMStaking.Get()
	if !ok {
		return utils.None[staking.Genesis](), nil
	}
	genesis := staking.Genesis{Params: staking.DefaultParams()}
	if p, ok := stakingConfig.Params.Get(); ok {
		params, err := p.Staking()
		if err != nil {
			return utils.None[staking.Genesis](), err
		}
		genesis.Params = params
	}
	for _, v := range fc.Validators {
		stake, ok := v.EVMStake.Get()
		if !ok {
			return utils.None[staking.Genesis](), fmt.Errorf("validator %s is missing evm_stake", v.ValidatorKey)
		}
		genesis.Validators = append(genesis.Validators, staking.GenesisValidator{
			Operator:          stake.Operator,
			ConsensusPubkey:   common.BytesToHash(v.ValidatorKey.Bytes()),
			SelfDelegation:    (*uint256.Int)(&stake.SelfDelegation).ToBig(),
			MinSelfDelegation: (*uint256.Int)(&stake.MinSelfDelegation).ToBig(),
		})
	}
	if err := genesis.Validate(); err != nil {
		return utils.None[staking.Genesis](), err
	}
	if alloc := genesisAlloc(fc); alloc != nil {
		for _, v := range genesis.Validators {
			balance := new(big.Int)
			if b := alloc[v.Operator].Balance; b != nil {
				balance = b.ToBig()
			}
			if balance.Cmp(v.SelfDelegation) < 0 {
				return utils.None[staking.Genesis](), fmt.Errorf("operator %s cannot pay its self_delegation", v.Operator)
			}
		}
	}
	return utils.Some(genesis), nil
}

type stakingAccount struct {
	key  *ecdsa.PrivateKey
	addr common.Address
}

func newStakingAccount(name string) stakingAccount {
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("parity/staking/" + name)))
	if err != nil {
		panic(err)
	}
	return stakingAccount{key: key, addr: crypto.PubkeyToAddress(key.PublicKey)}
}

// stakingConfig returns an autobahn.json with evm_governance and evm_staking,
// one validator per operator staking stakes[i] SEI, and an evm_alloc paying
// each operator its stake and 5 SEI more, and each of funded 1000 SEI.
func stakingConfig(name string, operators []stakingAccount, stakes []int64, funded []stakingAccount) *autobahnFile {
	fc := config.AutobahnFileConfig{
		PersistentStateDir: "/tmp/axion-parity",
		DialInterval:       jsonutil.Duration(10 * time.Second),
	}
	var validators []autobahnValidator
	alloc := map[common.Address]genesisAccount{}
	for i, op := range operators {
		host, err := tcp.ParseHostPort(fmt.Sprintf("localhost:%d", 26660+i))
		if err != nil {
			panic(err)
		}
		validators = append(validators, newAutobahnValidator(
			atypes.SecretKeyFromED25519(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/validator/%d", name, i)))).Public(),
			ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/node/%d", name, i))),
			host,
			common.BigToAddress(big.NewInt(int64(0xc1+i))),
			evmGenesisStake{
				Operator:          op.addr,
				SelfDelegation:    hexAmount(sei(stakes[i])),
				MinSelfDelegation: hexAmount(sei(1)),
			},
		))
		alloc[op.addr] = genesisAccount{Balance: utils.Some(hexAmount(sei(stakes[i] + 5)))}
	}
	for _, a := range funded {
		alloc[a.addr] = genesisAccount{Balance: utils.Some(hexAmount(sei(1000)))}
	}
	if len(operators) > 0 {
		first := alloc[operators[0].addr]
		first.Nonce = 3
		alloc[operators[0].addr] = first
	}
	// Storage gives an evm_alloc account no nonce, with or without a balance.
	alloc[storageAccount] = genesisAccount{
		Balance: utils.Some(hexAmount(sei(1))),
		Storage: map[common.Hash]common.Hash{common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(9))},
	}
	alloc[storageOnlyAccount] = genesisAccount{
		Storage: map[common.Hash]common.Hash{
			common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(11)),
			common.BigToHash(big.NewInt(3)): {},
		},
	}
	alloc[zeroStorageAccount] = genesisAccount{
		Storage: map[common.Hash]common.Hash{common.BigToHash(big.NewInt(2)): {}},
	}
	alloc[stakingContract] = genesisAccount{
		Nonce: 1,
		Code:  stakingContractCode,
		Storage: map[common.Hash]common.Hash{
			common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(42)),
			common.BigToHash(big.NewInt(1)): {},
			common.BigToHash(big.NewInt(5)): common.BigToHash(big.NewInt(7)),
		},
	}
	alloc[common.HexToAddress("0xb0b")] = genesisAccount{Nonce: 2, Balance: utils.Some(hexAmount(new(big.Int)))}
	return newAutobahnFile(
		fc,
		validators,
		utils.Some(evmGovernance{Params: newEVMGovernanceParams(gov.DefaultParams())}),
		utils.Some(evmStaking{}),
		alloc,
	)
}

// stakingContract is an evm_alloc account with code, a nonce and storage and
// no balance, whose code returns its storage slot 0.
var (
	storageAccount      = common.HexToAddress("0x5701")
	storageOnlyAccount  = common.HexToAddress("0x5702")
	zeroStorageAccount  = common.HexToAddress("0x5703")
	stakingContract     = common.HexToAddress("0xc0de")
	stakingContractCode = hexutil.MustDecode("0x60005460005260206000f3")
)

// marshalAutobahn returns fc as JSON, with each evm_alloc account that sets
// only a balance written as that balance alone.
func marshalAutobahn(fc *autobahnFile) []byte {
	raw, err := json.Marshal(fc)
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		panic(err)
	}
	if alloc, ok := m["evm_alloc"].(map[string]any); ok {
		for addr, a := range alloc {
			if a := a.(map[string]any); len(a) == 1 && a["balance"] != nil {
				alloc[addr] = a["balance"]
			}
		}
	}
	if raw, err = json.Marshal(m); err != nil {
		panic(err)
	}
	return raw
}

// marshalNativeGenesis renders fc as an Axion-native strict genesis.json.
func marshalNativeGenesis(fc *autobahnFile, rewards *distributionCase) string {
	validators := make([]map[string]any, 0, len(fc.Validators))
	for _, v := range fc.Validators {
		pk := strings.TrimPrefix(v.ValidatorKey.String(), "validator:ed25519:public:")
		entry := map[string]any{
			"validator_key": "0x" + pk,
		}
		if voter, ok := v.EVMVoter.Get(); ok {
			entry["evm_voter"] = strings.ToLower(voter.Hex())
		}
		if stake, ok := v.EVMStake.Get(); ok {
			entry["evm_stake"] = map[string]any{
				"operator":            strings.ToLower(stake.Operator.Hex()),
				"self_delegation":     stake.SelfDelegation.String(),
				"min_self_delegation": stake.MinSelfDelegation.String(),
			}
		}
		validators = append(validators, entry)
	}
	accounts := genesisAlloc(fc)
	alloc := make(map[string]any, len(accounts))
	for addr, a := range accounts {
		acct := map[string]any{}
		if a.Balance != nil {
			acct["balance"] = a.Balance.Hex()
		}
		if a.Nonce != 0 {
			acct["nonce"] = uint64(a.Nonce)
		}
		if len(a.Code) > 0 {
			acct["code"] = hexutil.Encode(a.Code)
		}
		if len(a.Storage) > 0 {
			storage := make(map[string]string, len(a.Storage))
			for k, val := range a.Storage {
				storage[k.Hex()] = val.Hex()
			}
			acct["storage"] = storage
		}
		alloc[strings.ToLower(addr.Hex())] = acct
	}
	doc := map[string]any{
		"version":         1,
		"chain_id":        "axion-parity-1",
		"evm_chain_id":    fc.EVMChainID,
		"genesis_time":    time.Unix(stakingStart, 0).UTC(),
		"initial_height":  1,
		"block_gas_limit": 30_000_000,
		"epoch": map[string]any{
			"max_gas": 30_000_000,
		},
		"validators": validators,
		"evm_alloc":  alloc,
	}
	if govCfg, ok := fc.EVMGovernance.Get(); ok {
		gp, err := govCfg.Params.Gov()
		if err != nil {
			panic(err)
		}
		applied := govCfg.AppliedUpgrades
		if applied == nil {
			applied = []string{}
		}
		doc["evm_governance"] = map[string]any{
			"params": map[string]any{
				"voting_period_ns":           gp.VotingPeriod,
				"expedited_voting_period_ns": gp.ExpeditedVotingPeriod,
				"min_deposit":                gp.MinDeposit.String(),
				"max_deposit_period_ns":      gp.MaxDepositPeriod,
				"min_expedited_deposit":      gp.MinExpeditedDeposit.String(),
				"quorum":                     gp.Quorum,
				"threshold":                  gp.Threshold,
				"veto_threshold":             gp.VetoThreshold,
				"expedited_quorum":           gp.ExpeditedQuorum,
				"expedited_threshold":        gp.ExpeditedThreshold,
			},
			"starting_proposal_id": govCfg.StartingProposalID,
			"applied_upgrades":     applied,
		}
	}
	if stakeCfg, ok := fc.EVMStaking.Get(); ok {
		st := map[string]any{}
		if sp, ok := stakeCfg.Params.Get(); ok {
			p, err := sp.Staking()
			if err != nil {
				panic(err)
			}
			// Generated chains use the default create_validator_enabled
			// (false). The g2 API has no such field.
			st["params"] = map[string]any{
				"unbonding_time_ns":                      p.UnbondingTime,
				"max_validators":                         p.MaxValidators,
				"max_entries":                            p.MaxEntries,
				"max_voting_power_ratio":                 p.MaxVotingPowerRatio.String(),
				"max_voting_power_enforcement_threshold": p.MaxVotingPowerEnforcementThreshold.String(),
			}
		}
		doc["evm_staking"] = st
	}
	if rewards != nil {
		doc["evm_distribution"] = rewards.genesis
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// Configured by the main profile only. Both clients accept the same
// evm_distribution JSON, including the default for withdraw_addr_enabled.
type distributionCase struct {
	genesis  any
	coinbase common.Address
	txs      map[uint64][]*ethtypes.DynamicFeeTx
	claimAt  uint64
}

// stakingCases returns chains of blocks that run EVM-only staking, each
// block's pre-state the post-state of the one before.
func stakingCases(seed int64, chains int) []tcase {
	var cases []tcase
	for c := range chains {
		cases = append(cases, stakingChain(seed, c)...)
	}
	cases = append(cases, autobahnParamsChain()...)
	cases = append(cases, govStakingElectorateChain()...)
	return cases
}

// autobahnParamsChain runs a governed chain that updates the autobahn params
// subspace via governance and reads the updated value back from 0x1013.
func autobahnParamsChain() []tcase {
	voter := newStakingAccount("autobahn-params/voter/0")
	fc := stakingConfig("autobahn-params", []stakingAccount{voter}, []int64{10}, nil)
	fc.EVMStaking = utils.None[evmStaking]()
	fc.Validators[0].EVMStake = utils.None[evmGenesisStake]()
	govParams := gov.DefaultParams()
	fc.Validators[0].EVMVoter = utils.Some(voter.addr)
	deposit := new(big.Int).Set(govParams.MinDeposit)
	fc.EVMAlloc[voter.addr] = genesisAccount{
		Balance: utils.Some(hexAmount(new(big.Int).Add(deposit, sei(100)))),
		Nonce:   0,
	}
	raw := marshalAutobahn(fc)
	nativeGenesis := marshalNativeGenesis(fc, nil)
	if _, err := loadAutobahn(string(raw)); err != nil {
		panic(fmt.Errorf("autobahn params chain: %w", err))
	}
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	type paramChange struct {
		Subspace string
		Key      string
		Value    []byte
	}
	word := func(v uint64) []byte { return common.BigToHash(new(big.Int).SetUint64(v)).Bytes() }
	submitData, err := gov.ABI.Pack(
		gov.SubmitParamChangeProposalMethod,
		"autobahn",
		"update autobahn params",
		false,
		[]paramChange{
			{Subspace: params.SubspaceAutobahn, Key: params.KeyAutobahnEpochLength, Value: word(54_000)},
			{Subspace: params.SubspaceAutobahn, Key: params.KeyAutobahnLaneRangeCap, Value: word(12)},
			{Subspace: params.SubspaceAutobahn, Key: params.KeyAutobahnMaxTxs, Value: word(1_500)},
		},
	)
	if err != nil {
		panic(err)
	}
	voteData, err := gov.ABI.Pack(gov.VoteMethod, uint64(1), int32(1))
	if err != nil {
		panic(err)
	}
	queryData, err := params.ABI.Pack(params.ParamMethod, params.SubspaceAutobahn, params.KeyAutobahnEpochLength)
	if err != nil {
		panic(err)
	}
	sign := func(nonce uint64, to common.Address, value *big.Int, data []byte) string {
		tx := &ethtypes.DynamicFeeTx{
			ChainID:   big.NewInt(chainID),
			Nonce:     nonce,
			GasTipCap: new(big.Int),
			GasFeeCap: big.NewInt(1),
			Gas:       5_000_000,
			To:        &to,
			Value:     value,
			Data:      data,
		}
		b, err := ethtypes.MustSignNewTx(voter.key, signer, tx).MarshalBinary()
		if err != nil {
			panic(err)
		}
		return hexutil.Encode(b)
	}
	steps := []struct {
		number uint64
		ts     uint64
		txs    []string
	}{
		{1, stakingStart + 1, []string{}},
		{2, stakingStart + 2, []string{
			sign(0, gov.Address, deposit, submitData),
			sign(1, gov.Address, new(big.Int), voteData),
			sign(2, params.Address, new(big.Int), queryData),
		}},
	}
	var (
		pre   = []account{}
		cases []tcase
	)
	epoch := uint64(0)
	for _, step := range steps {
		ctx := blockCtx{
			Number:     step.number,
			Timestamp:  step.ts,
			GasLimit:   30_000_000,
			Coinbase:   "0x00000000000000000000000000000000000000fe",
			BaseFee:    common.Hash{}.Hex(),
			Prevrandao: common.Hash{}.Hex(),
			ParentHash: common.Hash{}.Hex(),
			Epoch:      &epoch,
		}
		in := input{ChainID: chainID, Fork: "sei-amsterdam", Context: ctx, PreState: pre, Txs: step.txs, Autobahn: string(raw), Genesis: nativeGenesis}
		o, err := run(in)
		if err != nil || !o.Valid {
			panic(fmt.Errorf("autobahn params block %d: err=%v valid=%v msg=%s", step.number, err, o.Valid, o.Error))
		}
		for i, rc := range o.Receipts {
			if rc == nil || rc.Status != 1 {
				panic(fmt.Errorf("autobahn params block %d tx %d reverted", step.number, i))
			}
		}
		cases = append(cases, tcase{Name: fmt.Sprintf("autobahn-params/%d", step.number), Input: in, Output: o})
		pre = o.PostState
	}
	return cases
}

// govStakingElectorateChain runs a staking-enabled governed chain where votes
// end across delegation changes and an epoch close while votes are counted.
func govStakingElectorateChain() []tcase {
	op0 := newStakingAccount("gov-staking/op/0")
	op1 := newStakingAccount("gov-staking/op/1")
	del0 := newStakingAccount("gov-staking/del/0")
	fc := stakingConfig("gov-staking", []stakingAccount{op0, op1}, []int64{10, 100}, []stakingAccount{del0})
	govParams := gov.DefaultParams()
	govParams.VotingPeriod = uint64(2 * stakingBlockSeconds * time.Second)
	govParams.ExpeditedVotingPeriod = uint64(stakingBlockSeconds * time.Second)
	govParams.MinDeposit = sei(1)
	govParams.MinExpeditedDeposit = sei(2)
	fc.EVMGovernance = utils.Some(evmGovernance{
		Params: newEVMGovernanceParams(govParams),
	})
	raw := marshalAutobahn(fc)
	nativeGenesis := marshalNativeGenesis(fc, nil)
	if _, err := loadAutobahn(string(raw)); err != nil {
		panic(fmt.Errorf("gov staking electorate chain: %w", err))
	}
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	nonces := map[common.Address]uint64{op0.addr: 3}
	sign := func(from stakingAccount, to common.Address, value *big.Int, data []byte) string {
		tx := &ethtypes.DynamicFeeTx{
			ChainID:   big.NewInt(chainID),
			Nonce:     nonces[from.addr],
			GasTipCap: new(big.Int),
			GasFeeCap: big.NewInt(1),
			Gas:       5_000_000,
			To:        &to,
			Value:     value,
			Data:      data,
		}
		nonces[from.addr]++
		b, err := ethtypes.MustSignNewTx(from.key, signer, tx).MarshalBinary()
		if err != nil {
			panic(err)
		}
		return hexutil.Encode(b)
	}
	pack := func(abiFn func() ([]byte, error)) []byte {
		b, err := abiFn()
		if err != nil {
			panic(err)
		}
		return b
	}
	delOp0 := pack(func() ([]byte, error) { return staking.ABI.Pack(staking.DelegateMethod, op0.addr) })
	undelOp0 := pack(func() ([]byte, error) { return staking.ABI.Pack(staking.UndelegateMethod, op0.addr, sei(25)) })
	submit1 := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.SubmitTextProposalMethod, "p1", "staking electorate", false) })
	submit2 := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.SubmitTextProposalMethod, "p2", "across epoch close", true) })
	vote1Yes := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.VoteMethod, uint64(1), int32(1)) })
	vote1No := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.VoteMethod, uint64(1), int32(3)) })
	vote2Yes := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.VoteMethod, uint64(2), int32(1)) })
	vote2No := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.VoteMethod, uint64(2), int32(3)) })
	tally1 := pack(func() ([]byte, error) { return gov.ABI.Pack(gov.TallyResultMethod, uint64(1)) })

	const epochLength = uint64(3)
	type step struct {
		number uint64
		txs    []string
	}
	// Block 1 (epoch 0): genesis setup.
	// Block 2 (epoch 0): del0 delegates 25 SEI to op0 (activates after epoch 1 closes at block 6).
	// Blocks 3..6: advance through epoch 0 and epoch 1 closes.
	// Block 7 (epoch 2): submit p1 (ends at block 9, closing epoch 2); op0 & del0 vote YES, op1 votes NO.
	// Block 8 (epoch 2): del0 stages undelegation of 25 SEI from op0; submit expedited p2 (ends at block 9).
	// Block 9 (closing epoch 2): p1 & p2 settle with staking electorate; query tallyResult(1).
	// Blocks 10..12 (closing epoch 3): undelegation takes effect at epoch 3 close; settle release work.
	steps := []step{
		{1, []string{}},
		{2, []string{sign(del0, staking.Address, sei(25), delOp0)}},
		{3, []string{}},
		{4, []string{}},
		{5, []string{}},
		{6, []string{}},
		{7, []string{
			sign(op0, gov.Address, sei(1), submit1),
			sign(op0, gov.Address, new(big.Int), vote1Yes),
			sign(del0, gov.Address, new(big.Int), vote1Yes),
			sign(op1, gov.Address, new(big.Int), vote1No),
		}},
		{8, []string{
			sign(del0, staking.Address, new(big.Int), undelOp0),
			sign(op0, gov.Address, sei(2), submit2),
			sign(op0, gov.Address, new(big.Int), vote2Yes),
			sign(del0, gov.Address, new(big.Int), vote2Yes),
			sign(op1, gov.Address, new(big.Int), vote2No),
		}},
		{9, []string{sign(op0, gov.Address, new(big.Int), tally1)}},
		{10, []string{}},
		{11, []string{}},
		{12, []string{}},
	}
	var (
		pre   = []account{}
		cases []tcase
	)
	for _, s := range steps {
		epoch := (s.number - 1) / epochLength
		ctx := blockCtx{
			Number:     s.number,
			Timestamp:  stakingStart + s.number*stakingBlockSeconds,
			GasLimit:   30_000_000,
			Coinbase:   "0x00000000000000000000000000000000000000fe",
			BaseFee:    common.Hash{}.Hex(),
			Prevrandao: common.Hash{}.Hex(),
			ParentHash: common.Hash{}.Hex(),
			Epoch:      &epoch,
		}
		if s.number%epochLength == 0 {
			ctx.ClosingEpoch = &epoch
		}
		in := input{ChainID: chainID, Fork: "sei-amsterdam", Context: ctx, PreState: pre, Txs: s.txs, Autobahn: string(raw), Genesis: nativeGenesis}
		o, err := run(in)
		if err != nil || !o.Valid {
			panic(fmt.Errorf("gov staking electorate block %d: err=%v valid=%v msg=%s", s.number, err, o.Valid, o.Error))
		}
		for i, rc := range o.Receipts {
			if rc == nil || rc.Status != 1 {
				panic(fmt.Errorf("gov staking electorate block %d tx %d reverted", s.number, i))
			}
		}
		cases = append(cases, tcase{Name: fmt.Sprintf("gov-staking-electorate/%d", s.number), Input: in, Output: o})
		pre = o.PostState
	}
	return cases
}

func stakingChain(seed int64, c int) []tcase {
	r := rand.New(rand.NewSource(seed*1_000 + int64(c)))
	name := fmt.Sprintf("%d/%d", seed, c)
	operators := make([]stakingAccount, 2+r.Intn(3))
	stakes := make([]int64, len(operators))
	for i := range operators {
		operators[i] = newStakingAccount(fmt.Sprintf("%s/operator/%d", name, i))
		stakes[i] = 1 + int64(r.Intn(50))
	}
	delegators := []stakingAccount{newStakingAccount(name + "/delegator/0"), newStakingAccount(name + "/delegator/1")}
	fc := stakingConfig(name, operators, stakes, delegators)
	params := staking.DefaultParams()
	params.UnbondingTime = uint64(2 * stakingBlockSeconds * time.Second)
	setup := r.Intn(3)
	epochLength := uint64(2 + r.Intn(3))
	blocks := 4*epochLength + uint64(r.Intn(6))
	rewards := configureDistribution(fc, c, epochLength, operators, delegators[0].addr)
	switch setup {
	case 0:
		// Default params.
	case 1:
		// Leave both of the scripted delegations below the enforcement threshold.
		if rewards == nil {
			params.MaxVotingPowerRatio = big.NewInt(600_000_000_000_000_000)
			params.MaxVotingPowerEnforcementThreshold = new(big.Int)
		}
		fc.EVMStaking = utils.Some(evmStaking{Params: utils.Some(newEVMStakingParams(params))})
	default:
		params.MaxValidators = uint32(len(operators))
		fc.EVMStaking = utils.Some(evmStaking{Params: utils.Some(newEVMStakingParams(params))})
	}
	raw := marshalAutobahn(fc)
	nativeGenesis := marshalNativeGenesis(fc, rewards)
	if _, err := loadAutobahn(string(raw)); err != nil {
		panic(fmt.Errorf("staking chain %s: %w", name, err))
	}
	var pre []account
	for addr, a := range genesisAlloc(fc) {
		balance := "0"
		if a.Balance != nil {
			balance = a.Balance.Dec()
		}
		pre = append(pre, account{Address: strings.ToLower(addr.Hex()), Balance: balance, Nonce: a.Nonce, Code: "0x", Storage: []slot{}})
	}
	callers := append(append([]stakingAccount{}, operators...), delegators...)
	if rewards != nil {
		// Keep the claimant's delegations and the two validators' self
		// delegations intact until the scripted withdrawals.
		callers = append(append([]stakingAccount{}, operators[2:]...), delegators[1:]...)
	}
	targets := []common.Address{stakingContract}
	for _, op := range operators {
		targets = append(targets, op.addr)
	}
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	var cases []tcase
	for number := uint64(1); number <= blocks; number++ {
		nonces := map[common.Address]uint64{}
		for _, a := range pre {
			nonces[common.HexToAddress(a.Address)] = a.Nonce
		}
		epoch := (number - 1) / epochLength
		ctx := blockCtx{
			Number:     number,
			Timestamp:  stakingStart + number*stakingBlockSeconds,
			GasLimit:   30_000_000,
			Coinbase:   "0x00000000000000000000000000000000000000fe",
			BaseFee:    common.Hash{}.Hex(),
			Prevrandao: hexutil.Encode(randBytes(r, 32)),
			ParentHash: hexutil.Encode(randBytes(r, 32)),
			Epoch:      &epoch,
		}
		if number%epochLength == 0 {
			ctx.ClosingEpoch = &epoch
		}
		if rewards != nil {
			ctx.Coinbase = rewards.coinbase.Hex()
			ctx.BaseFee = common.BigToHash(big.NewInt(1_000_000_000)).Hex()
		}
		in := input{ChainID: chainID, Fork: "sei-amsterdam", Context: ctx, PreState: pre, Txs: []string{}, Autobahn: string(raw), Genesis: nativeGenesis}
		if number == 1 {
			// The first block has no parent, and sets up evm_alloc itself.
			in.Context.ParentHash = common.Hash{}.Hex()
			in.PreState = []account{}
		}
		appendTx := func(from stakingAccount, tx *ethtypes.DynamicFeeTx) {
			tx.ChainID, tx.Nonce = big.NewInt(chainID), nonces[from.addr]
			tx.GasTipCap, tx.GasFeeCap = new(big.Int), big.NewInt(1)
			if rewards != nil {
				tx.GasTipCap, tx.GasFeeCap = big.NewInt(2_000_000_000), big.NewInt(3_000_000_000)
			}
			raw, err := ethtypes.MustSignNewTx(from.key, signer, tx).MarshalBinary()
			if err != nil {
				panic(err)
			}
			in.Txs = append(in.Txs, hexutil.Encode(raw))
			nonces[from.addr]++
		}
		if rewards != nil {
			for _, tx := range rewards.txs[number] {
				appendTx(delegators[0], tx)
			}
		}
		for range r.Intn(5) {
			from := callers[r.Intn(len(callers))]
			tx := &ethtypes.DynamicFeeTx{Gas: 2_000_000, To: &staking.Address}
			pick := func() common.Address { return targets[r.Intn(len(targets))] }
			amount := sei(1 + int64(r.Intn(15)))
			if r.Intn(8) == 0 {
				amount.Add(amount, big.NewInt(1))
			}
			var err error
			switch r.Intn(5) {
			case 0, 1:
				tx.Value = amount
				tx.Data, err = staking.ABI.Pack(staking.DelegateMethod, pick())
			case 2:
				tx.Data, err = staking.ABI.Pack(staking.UndelegateMethod, pick(), amount)
			case 3:
				tx.Data, err = staking.ABI.Pack(staking.RedelegateMethod, pick(), pick(), amount)
			default:
				tx.To, tx.Value, tx.Gas = &targets[0], sei(1), 21_000
			}
			if err != nil {
				panic(err)
			}
			appendTx(from, tx)
		}
		o, err := run(in)
		if err != nil {
			panic(fmt.Errorf("staking chain %s block %d: %w", name, number, err))
		}
		if !o.Valid {
			panic(fmt.Errorf("staking chain %s block %d is invalid: %s", name, number, o.Error))
		}
		if rewards != nil && number == rewards.claimAt {
			claim := o.Receipts[0]
			if claim == nil || claim.Status != 1 || len(claim.Logs) != 2 {
				panic(fmt.Errorf("staking chain %s block %d: expected two withdrawals", name, number))
			}
			for _, event := range claim.Logs {
				if common.HexToHash(event.Data) == (common.Hash{}) {
					panic(fmt.Errorf("staking chain %s block %d: empty reward", name, number))
				}
			}
		}
		cases = append(cases, tcase{Name: fmt.Sprintf("staking/%s/%d", name, number), Input: in, Output: o})
		pre = o.PostState
	}
	return cases
}
