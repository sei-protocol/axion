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

	"github.com/sei-protocol/sei-chain/giga/evmonly"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/gov"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	atypes "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/types"
	"github.com/sei-protocol/sei-chain/sei-tendermint/config"
	"github.com/sei-protocol/sei-chain/sei-tendermint/crypto/ed25519"
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/evmonlyapp"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
	jsonutil "github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/json"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils/tcp"
)

// stakingBlockSeconds is the time between the blocks of a staking chain.
const stakingBlockSeconds = 600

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
	return newGovRegistry(params, governance.StartingProposalID, electorate,
		evmonlyapp.GovUpgrades{Applied: governance.AppliedUpgrades}, genesis), nil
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
		EVMGovernance:      utils.Some(config.EVMGovernance{Params: config.NewEVMGovernanceParams(gov.DefaultParams())}),
		EVMStaking:         utils.Some(config.EVMStaking{}),
	}
	alloc := map[common.Address]genesisAccount{}
	for i, op := range operators {
		host, err := tcp.ParseHostPort(fmt.Sprintf("localhost:%d", 26660+i))
		if err != nil {
			panic(err)
		}
		fc.Validators = append(fc.Validators, config.AutobahnValidator{
			ValidatorKey: atypes.SecretKeyFromED25519(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/validator/%d", name, i)))).Public(),
			NodeKey:      nodeKey(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/node/%d", name, i)))),
			Address:      host,
			EVMVoter:     utils.Some(common.BigToAddress(big.NewInt(int64(0xc1 + i)))),
			EVMStake: utils.Some(config.EVMGenesisStake{
				Operator:          op.addr,
				SelfDelegation:    hexAmount(sei(stakes[i])),
				MinSelfDelegation: hexAmount(sei(1)),
			}),
		})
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
	return newAutobahnFile(fc, alloc)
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

// marshalAxionGenesis returns fc as a strict Axion-native genesis.json.
func marshalAxionGenesis(fc *autobahnFile) []byte {
	validators := make([]map[string]any, 0, len(fc.Validators))
	for _, v := range fc.Validators {
		rawKey := strings.TrimPrefix(v.ValidatorKey.String(), "validator:ed25519:public:")
		entry := map[string]any{"validator_key": "0x" + rawKey}
		if voter, ok := v.EVMVoter.Get(); ok {
			entry["evm_voter"] = strings.ToLower(voter.Hex())
		}
		if s, ok := v.EVMStake.Get(); ok {
			entry["evm_stake"] = map[string]any{
				"operator":            strings.ToLower(s.Operator.Hex()),
				"self_delegation":     s.SelfDelegation.String(),
				"min_self_delegation": s.MinSelfDelegation.String(),
			}
		}
		validators = append(validators, entry)
	}
	alloc := make(map[string]any, len(fc.EVMAlloc))
	for addr, a := range genesisAlloc(fc) {
		obj := map[string]any{}
		if a.Balance != nil {
			obj["balance"] = hexutil.EncodeBig(a.Balance.ToBig())
		}
		if a.Nonce != 0 {
			obj["nonce"] = a.Nonce
		}
		if len(a.Code) != 0 {
			obj["code"] = hexutil.Encode(a.Code)
		}
		if len(a.Storage) != 0 {
			storage := make(map[string]string, len(a.Storage))
			for slot, val := range a.Storage {
				storage[slot.Hex()] = val.Hex()
			}
			obj["storage"] = storage
		}
		alloc[strings.ToLower(addr.Hex())] = obj
	}
	doc := map[string]any{
		"version":         1,
		"chain_id":        "axion-parity",
		"evm_chain_id":    fc.EVMChainID,
		"genesis_time":    "2026-01-01T00:00:00Z",
		"initial_height":  1,
		"block_gas_limit": uint64(100_000_000),
		"epoch":           map[string]any{"max_gas": uint64(100_000_000)},
		"validators":      validators,
		"evm_alloc":       alloc,
	}
	if g, ok := fc.EVMGovernance.Get(); ok {
		p := g.Params
		doc["evm_governance"] = map[string]any{
			"params": map[string]any{
				"voting_period_ns":           int64(p.VotingPeriod),
				"expedited_voting_period_ns": int64(p.ExpeditedVotingPeriod),
				"max_deposit_period_ns":      int64(p.MaxDepositPeriod),
				"min_deposit":                p.MinDeposit.String(),
				"min_expedited_deposit":      p.MinExpeditedDeposit.String(),
				"quorum":                     p.Quorum,
				"threshold":                  p.Threshold,
				"veto_threshold":             p.VetoThreshold,
				"expedited_quorum":           p.ExpeditedQuorum,
				"expedited_threshold":        p.ExpeditedThreshold,
			},
			"starting_proposal_id": g.StartingProposalID,
			"applied_upgrades":     []string{},
		}
	}
	if s, ok := fc.EVMStaking.Get(); ok {
		st := map[string]any{}
		if p, ok := s.Params.Get(); ok {
			sp := map[string]any{
				"unbonding_time_ns":        int64(p.UnbondingTime),
				"max_validators":           p.MaxValidators,
				"max_entries":              p.MaxEntries,
				"max_voting_power_ratio":   p.MaxVotingPowerRatio.String(),
				"create_validator_enabled": p.CreateValidatorEnabled,
			}
			if t, ok := p.MaxVotingPowerEnforcementThreshold.Get(); ok {
				sp["max_voting_power_enforcement_threshold"] = t.String()
			}
			st["params"] = sp
		}
		doc["evm_staking"] = st
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}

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

// stakingCases returns chains of blocks that run EVM-only staking from an
// autobahn.json, each block's pre-state the post-state of the one before, and
// autobahn.json files with evm_staking that a node starts from or refuses.
func stakingCases(seed int64, chains int) []tcase {
	var cases []tcase
	for c := range chains {
		cases = append(cases, stakingChain(seed, c)...)
	}
	return append(cases, stakingConfigCases()...)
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
	switch r.Intn(3) {
	case 0:
		// Default params.
	case 1:
		params.MaxVotingPowerRatio = big.NewInt(600_000_000_000_000_000)
		params.MaxVotingPowerEnforcementThreshold = new(big.Int)
		fc.EVMStaking = utils.Some(config.EVMStaking{Params: utils.Some(config.NewEVMStakingParams(params))})
	default:
		params.MaxValidators = uint32(len(operators))
		fc.EVMStaking = utils.Some(config.EVMStaking{Params: utils.Some(config.NewEVMStakingParams(params))})
	}
	raw := marshalAutobahn(fc)
	if _, err := loadAutobahn(string(raw)); err != nil {
		panic(fmt.Errorf("staking chain %s: %w", name, err))
	}
	axionGenesis := string(marshalAxionGenesis(fc))
	var pre []account
	for addr, a := range genesisAlloc(fc) {
		balance := "0"
		if a.Balance != nil {
			balance = a.Balance.Dec()
		}
		pre = append(pre, account{Address: strings.ToLower(addr.Hex()), Balance: balance, Nonce: a.Nonce, Code: "0x", Storage: []slot{}})
	}
	callers := append(append([]stakingAccount{}, operators...), delegators...)
	targets := []common.Address{stakingContract}
	for _, op := range operators {
		targets = append(targets, op.addr)
	}
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	epochLength := uint64(2 + r.Intn(3))
	blocks := 4*epochLength + uint64(r.Intn(6))
	var cases []tcase
	for number := uint64(1); number <= blocks; number++ {
		nonces := map[common.Address]uint64{}
		for _, a := range pre {
			nonces[common.HexToAddress(a.Address)] = a.Nonce
		}
		epoch := (number - 1) / epochLength
		ctx := blockCtx{
			Number:     number,
			Timestamp:  1_700_000_000 + number*stakingBlockSeconds,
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
		in := input{ChainID: chainID, Fork: "sei-amsterdam", Context: ctx, PreState: pre, Txs: []string{}, Genesis: axionGenesis, autobahn: fc}
		if number == 1 {
			// The first block has no parent, and sets up evm_alloc itself.
			in.Context.ParentHash = common.Hash{}.Hex()
			in.PreState = []account{}
		}
		for range r.Intn(5) {
			from := callers[r.Intn(len(callers))]
			tx := &ethtypes.DynamicFeeTx{ChainID: big.NewInt(chainID), Nonce: nonces[from.addr], GasTipCap: new(big.Int), GasFeeCap: big.NewInt(1), Gas: 2_000_000, To: &staking.Address}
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
			raw, err := ethtypes.MustSignNewTx(from.key, signer, tx).MarshalBinary()
			if err != nil {
				panic(err)
			}
			in.Txs = append(in.Txs, hexutil.Encode(raw))
			nonces[from.addr]++
		}
		o, err := run(in)
		if err != nil {
			panic(fmt.Errorf("staking chain %s block %d: %w", name, number, err))
		}
		if !o.Valid {
			panic(fmt.Errorf("staking chain %s block %d is invalid: %s", name, number, o.Error))
		}
		cases = append(cases, tcase{Name: fmt.Sprintf("staking/%s/%d", name, number), Input: in, Output: o})
		pre = o.PostState
	}
	return cases
}

// stakingConfigCases returns semantic staking/governance/alloc genesis
// mutations, each validated by sei-chain (autobahnFile) and emitted as an
// Axion-native genesis.json for parity/axion.
func stakingConfigCases() []tcase {
	operators := []stakingAccount{newStakingAccount("config/operator/0"), newStakingAccount("config/operator/1")}
	base := stakingConfig("config", operators, []int64{30, 20}, nil)
	rawSei := marshalAutobahn(base)
	rawAxion := marshalAxionGenesis(base)
	type doc = map[string]any
	stake := func(m doc, i int) doc { return m["validators"].([]any)[i].(doc)["evm_stake"].(doc) }
	seiParams := func(m doc) doc {
		p := doc{"unbonding_time": "1h", "max_validators": 35, "max_entries": 7,
			"max_voting_power_ratio": "0x2c68af0bb140000", "max_voting_power_enforcement_threshold": "0xf4240"}
		m["evm_staking"] = doc{"params": p}
		return p
	}
	axionParams := func(m doc) doc {
		p := doc{"unbonding_time_ns": int64(time.Hour), "max_validators": 35, "max_entries": 7,
			"max_voting_power_ratio": "0x2c68af0bb140000", "max_voting_power_enforcement_threshold": "0xf4240"}
		m["evm_staking"] = doc{"params": p}
		return p
	}
	zero := "0x0000000000000000000000000000000000000000"
	both := func(fn func(doc)) (func(doc), func(doc)) { return fn, fn }
	type mutation struct {
		name  string
		sei   func(doc)
		axion func(doc)
	}
	same := func(name string, fn func(doc)) mutation {
		s, a := both(fn)
		return mutation{name, s, a}
	}
	mutations := []mutation{
		same("as generated", func(doc) {}),
		same("without evm_governance", func(m doc) {
			delete(m, "evm_governance")
			for _, v := range m["validators"].([]any) {
				delete(v.(doc), "evm_voter")
			}
		}),
		same("evm_staking null and no evm_stake", func(m doc) {
			m["evm_staking"] = nil
			for _, v := range m["validators"].([]any) {
				delete(v.(doc), "evm_stake")
			}
		}),
		same("evm_stake without evm_staking", func(m doc) { delete(m, "evm_staking") }),
		same("a validator without evm_stake", func(m doc) { delete(m["validators"].([]any)[1].(doc), "evm_stake") }),
		same("evm_stake null", func(m doc) { m["validators"].([]any)[1].(doc)["evm_stake"] = nil }),
		same("zero operator", func(m doc) { stake(m, 0)["operator"] = zero }),
		same("no operator", func(m doc) { delete(stake(m, 0), "operator") }),
		same("operator without 0x", func(m doc) { stake(m, 0)["operator"] = stake(m, 0)["operator"].(string)[2:] }),
		same("operator of 19 bytes", func(m doc) { stake(m, 0)["operator"] = stake(m, 0)["operator"].(string)[:40] }),
		same("zero self_delegation", func(m doc) { stake(m, 0)["self_delegation"] = "0x0" }),
		same("no self_delegation", func(m doc) { delete(stake(m, 0), "self_delegation") }),
		same("self_delegation null", func(m doc) { stake(m, 0)["self_delegation"] = nil }),
		same("self_delegation as a number", func(m doc) { stake(m, 0)["self_delegation"] = 30 }),
		same("self_delegation not whole usei", func(m doc) {
			stake(m, 0)["self_delegation"] = hexutil.EncodeBig(new(big.Int).Add(sei(30), big.NewInt(1)))
		}),
		same("self_delegation worth no power", func(m doc) {
			stake(m, 0)["self_delegation"] = hexutil.EncodeBig(big.NewInt(1_000_000_000_000))
			stake(m, 0)["min_self_delegation"] = hexutil.EncodeBig(big.NewInt(1_000_000_000_000))
		}),
		same("zero min_self_delegation", func(m doc) { stake(m, 0)["min_self_delegation"] = "0x0" }),
		same("min_self_delegation above self_delegation", func(m doc) { stake(m, 0)["min_self_delegation"] = hexutil.EncodeBig(sei(31)) }),
		same("shared operator", func(m doc) { stake(m, 1)["operator"] = stake(m, 0)["operator"] }),
		same("params null", func(m doc) { m["evm_staking"] = doc{"params": nil} }),
		same("empty params", func(m doc) { m["evm_staking"] = doc{"params": doc{}} }),
		{"params", func(m doc) { seiParams(m) }, func(m doc) { axionParams(m) }},
		{"params without the enforcement threshold",
			func(m doc) { delete(seiParams(m), "max_voting_power_enforcement_threshold") },
			func(m doc) { delete(axionParams(m), "max_voting_power_enforcement_threshold") }},
		{"zero enforcement threshold",
			func(m doc) { seiParams(m)["max_voting_power_enforcement_threshold"] = "0x0" },
			func(m doc) { axionParams(m)["max_voting_power_enforcement_threshold"] = "0x0" }},
		{"unbonding_time below a second",
			func(m doc) { seiParams(m)["unbonding_time"] = "0.5s" },
			func(m doc) { axionParams(m)["unbonding_time_ns"] = int64(500 * time.Millisecond) }},
		{"zero max_validators",
			func(m doc) { seiParams(m)["max_validators"] = 0 },
			func(m doc) { axionParams(m)["max_validators"] = 0 }},
		{"max_validators below the validators",
			func(m doc) { seiParams(m)["max_validators"] = 1 },
			func(m doc) { axionParams(m)["max_validators"] = 1 }},
		{"max_validators as a string",
			func(m doc) { seiParams(m)["max_validators"] = "35" },
			func(m doc) { axionParams(m)["max_validators"] = "35" }},
		{"fractional max_validators",
			func(m doc) { seiParams(m)["max_validators"] = 1.5 },
			func(m doc) { axionParams(m)["max_validators"] = 1.5 }},
		{"zero max_entries",
			func(m doc) { seiParams(m)["max_entries"] = 0 },
			func(m doc) { axionParams(m)["max_entries"] = 0 }},
		{"zero max_voting_power_ratio",
			func(m doc) { seiParams(m)["max_voting_power_ratio"] = "0x0" },
			func(m doc) { axionParams(m)["max_voting_power_ratio"] = "0x0" }},
		{"max_voting_power_ratio of one",
			func(m doc) { seiParams(m)["max_voting_power_ratio"] = "0xde0b6b3a7640000" },
			func(m doc) { axionParams(m)["max_voting_power_ratio"] = "0xde0b6b3a7640000" }},
		{"max_voting_power_ratio above one",
			func(m doc) { seiParams(m)["max_voting_power_ratio"] = "0xde0b6b3a7640001" },
			func(m doc) { axionParams(m)["max_voting_power_ratio"] = "0xde0b6b3a7640001" }},
		{"evm_alloc short of a self_delegation",
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = hexutil.EncodeBig(sei(29)) },
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = doc{"balance": hexutil.EncodeBig(sei(29))} }},
		same("evm_alloc without an operator", func(m doc) { delete(m["evm_alloc"].(doc), stake(m, 0)["operator"].(string)) }),
		same("no evm_alloc", func(m doc) { delete(m, "evm_alloc") }),
		{"evm_alloc operator balance null",
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = doc{"balance": nil, "nonce": "0x1"} },
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = doc{"balance": nil, "nonce": 1} }},
		{"evm_alloc account with an unknown field",
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = doc{"balance": hexutil.EncodeBig(sei(35)), "bal": "0x1"} },
			func(m doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = doc{"balance": hexutil.EncodeBig(sei(35)), "bal": "0x1"} }},
		same("evm_alloc sets the history contract", func(m doc) { m["evm_alloc"].(doc)["0x0000F90827F1C53a10cb7A02335B175320002935"] = doc{"code": "0x00"} }),
	}
	var cases []tcase
	for _, mu := range mutations {
		var ms, ma doc
		if err := json.Unmarshal(rawSei, &ms); err != nil {
			panic(err)
		}
		if err := json.Unmarshal(rawAxion, &ma); err != nil {
			panic(err)
		}
		mu.sei(ms)
		mu.axion(ma)
		seiText, err := json.Marshal(ms)
		if err != nil {
			panic(err)
		}
		axionText, err := json.Marshal(ma)
		if err != nil {
			panic(err)
		}
		fc, err := loadAutobahn(string(seiText))
		if err == nil {
			_, err = customPrecompiles(fc)
		}
		if err == nil {
			err = protocolAccountInAlloc(fc)
		}
		o := &output{Valid: err == nil}
		if err != nil {
			o.Error = err.Error()
		}
		cases = append(cases, tcase{Name: "staking-config/" + mu.name, Input: input{GenesisConfig: string(axionText)}, Output: o})
	}
	return cases
}

// protocolAccountInAlloc returns an error when fc's evm_alloc sets a protocol
// account, which makes a node panic as it builds its executor.
func protocolAccountInAlloc(fc *autobahnFile) error {
	alloc := genesisAlloc(fc)
	for addr := range evmonly.ProtocolAccounts() {
		if _, ok := alloc[addr]; ok {
			return fmt.Errorf("genesis alloc sets protocol account %s", addr)
		}
	}
	return nil
}
