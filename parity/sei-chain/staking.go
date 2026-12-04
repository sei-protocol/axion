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
	"github.com/sei-protocol/sei-chain/sei-tendermint/internal/p2p"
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
func loadAutobahn(text string) (*config.AutobahnFileConfig, error) {
	var fc config.AutobahnFileConfig
	if err := json.Unmarshal([]byte(text), &fc); err != nil {
		return nil, err
	}
	if err := fc.Validate(); err != nil {
		return nil, err
	}
	return &fc, nil
}

// customPrecompiles returns the registry a node starts with from fc, as
// sei-tendermint/node builds it: every validator weighs 1, and staking runs
// when fc sets evm_staking.
func customPrecompiles(fc *config.AutobahnFileConfig) (precompiles.Registry, error) {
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
	return evmonlyapp.NewGovRegistry(params, governance.StartingProposalID, electorate,
		evmonlyapp.GovUpgrades{Applied: governance.AppliedUpgrades}, genesis), nil
}

// stakingGenesis is sei-tendermint/node's evmOnlyStakingGenesis.
func stakingGenesis(fc *config.AutobahnFileConfig) (utils.Option[staking.Genesis], error) {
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
	if alloc, ok := fc.EVMGenesisAlloc().Get(); ok {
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
func stakingConfig(name string, operators []stakingAccount, stakes []int64, funded []stakingAccount) *config.AutobahnFileConfig {
	fc := &config.AutobahnFileConfig{
		MaxTxsPerBlock:     5_000,
		PersistentStateDir: "/tmp/seth-parity",
		DialInterval:       jsonutil.Duration(10 * time.Second),
		EVMChainID:         chainID,
		EVMGovernance:      utils.Some(config.EVMGovernance{Params: config.NewEVMGovernanceParams(gov.DefaultParams())}),
		EVMStaking:         utils.Some(config.EVMStaking{}),
	}
	alloc := map[common.Address]config.EVMGenesisAccount{}
	for i, op := range operators {
		host, err := tcp.ParseHostPort(fmt.Sprintf("localhost:%d", 26660+i))
		if err != nil {
			panic(err)
		}
		fc.Validators = append(fc.Validators, config.AutobahnValidator{
			ValidatorKey: atypes.SecretKeyFromED25519(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/validator/%d", name, i)))).Public(),
			NodeKey:      p2p.NodeSecretKey(ed25519.TestSecretKey([]byte(fmt.Sprintf("%s/node/%d", name, i)))).Public(),
			Address:      host,
			EVMVoter:     utils.Some(common.BigToAddress(big.NewInt(int64(0xc1 + i)))),
			EVMStake: utils.Some(config.EVMGenesisStake{
				Operator:          op.addr,
				SelfDelegation:    hexAmount(sei(stakes[i])),
				MinSelfDelegation: hexAmount(sei(1)),
			}),
		})
		alloc[op.addr] = config.EVMGenesisAccount{Balance: utils.Some(hexAmount(sei(stakes[i] + 5)))}
	}
	for _, a := range funded {
		alloc[a.addr] = config.EVMGenesisAccount{Balance: utils.Some(hexAmount(sei(1000)))}
	}
	if len(operators) > 0 {
		first := alloc[operators[0].addr]
		first.Nonce = 3
		alloc[operators[0].addr] = first
	}
	// Storage gives an evm_alloc account no nonce, with or without a balance.
	alloc[storageAccount] = config.EVMGenesisAccount{
		Balance: utils.Some(hexAmount(sei(1))),
		Storage: map[common.Hash]common.Hash{common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(9))},
	}
	alloc[storageOnlyAccount] = config.EVMGenesisAccount{
		Storage: map[common.Hash]common.Hash{
			common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(11)),
			common.BigToHash(big.NewInt(3)): {},
		},
	}
	alloc[zeroStorageAccount] = config.EVMGenesisAccount{
		Storage: map[common.Hash]common.Hash{common.BigToHash(big.NewInt(2)): {}},
	}
	alloc[stakingContract] = config.EVMGenesisAccount{
		Nonce: 1,
		Code:  stakingContractCode,
		Storage: map[common.Hash]common.Hash{
			common.BigToHash(big.NewInt(0)): common.BigToHash(big.NewInt(42)),
			common.BigToHash(big.NewInt(1)): {},
			common.BigToHash(big.NewInt(5)): common.BigToHash(big.NewInt(7)),
		},
	}
	alloc[common.HexToAddress("0xb0b")] = config.EVMGenesisAccount{Nonce: 2, Balance: utils.Some(hexAmount(new(big.Int)))}
	fc.EVMAlloc = utils.Some(alloc)
	return fc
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
func marshalAutobahn(fc *config.AutobahnFileConfig) []byte {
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
	var pre []account
	for addr, a := range fc.EVMAlloc.OrPanic("evm_alloc") {
		b, _ := a.Balance.Get()
		pre = append(pre, account{Address: strings.ToLower(addr.Hex()), Balance: (*uint256.Int)(&b).ToBig().String(), Nonce: uint64(a.Nonce), Code: "0x", Storage: []slot{}})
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
		in := input{ChainID: chainID, Fork: "sei-amsterdam", Context: ctx, PreState: pre, Txs: []string{}, Autobahn: string(raw)}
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

// stakingConfigCases returns autobahn.json files that change one part of a
// valid one with evm_staking, each with whether a node starts from it.
func stakingConfigCases() []tcase {
	operators := []stakingAccount{newStakingAccount("config/operator/0"), newStakingAccount("config/operator/1")}
	raw := marshalAutobahn(stakingConfig("config", operators, []int64{30, 20}, nil))
	type doc = map[string]any
	stake := func(m doc, i int) doc { return m["validators"].([]any)[i].(doc)["evm_stake"].(doc) }
	operatorAccount := func(m doc, account doc) { m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = account }
	params := func(m doc) doc {
		p := doc{"unbonding_time": "1h", "max_validators": 35, "max_entries": 7,
			"max_voting_power_ratio": "0x2c68af0bb140000", "max_voting_power_enforcement_threshold": "0xf4240"}
		m["evm_staking"] = doc{"params": p}
		return p
	}
	zero := "0x0000000000000000000000000000000000000000"
	mutations := []struct {
		name   string
		mutate func(doc)
	}{
		{"as generated", func(doc) {}},
		{"without evm_governance", func(m doc) {
			delete(m, "evm_governance")
			for _, v := range m["validators"].([]any) {
				delete(v.(doc), "evm_voter")
			}
		}},
		{"evm_staking null and no evm_stake", func(m doc) {
			m["evm_staking"] = nil
			for _, v := range m["validators"].([]any) {
				delete(v.(doc), "evm_stake")
			}
		}},
		{"evm_stake without evm_staking", func(m doc) { delete(m, "evm_staking") }},
		{"a validator without evm_stake", func(m doc) { delete(m["validators"].([]any)[1].(doc), "evm_stake") }},
		{"evm_stake null", func(m doc) { m["validators"].([]any)[1].(doc)["evm_stake"] = nil }},
		{"zero operator", func(m doc) { stake(m, 0)["operator"] = zero }},
		{"no operator", func(m doc) { delete(stake(m, 0), "operator") }},
		{"operator with 0X", func(m doc) { stake(m, 0)["operator"] = "0X" + stake(m, 0)["operator"].(string)[2:] }},
		{"operator without 0x", func(m doc) { stake(m, 0)["operator"] = stake(m, 0)["operator"].(string)[2:] }},
		{"operator of 19 bytes", func(m doc) { stake(m, 0)["operator"] = stake(m, 0)["operator"].(string)[:40] }},
		{"zero self_delegation", func(m doc) { stake(m, 0)["self_delegation"] = "0x0" }},
		{"no self_delegation", func(m doc) { delete(stake(m, 0), "self_delegation") }},
		{"self_delegation null", func(m doc) { stake(m, 0)["self_delegation"] = nil }},
		{"decimal self_delegation", func(m doc) { stake(m, 0)["self_delegation"] = sei(30).String() }},
		{"self_delegation as a number", func(m doc) { stake(m, 0)["self_delegation"] = 30 }},
		{"self_delegation with a leading zero", func(m doc) { stake(m, 0)["self_delegation"] = "0x0" + sei(30).Text(16) }},
		{"self_delegation with upper-case digits", func(m doc) { stake(m, 0)["self_delegation"] = "0x" + strings.ToUpper(sei(30).Text(16)) }},
		{"self_delegation not whole usei", func(m doc) {
			stake(m, 0)["self_delegation"] = hexutil.EncodeBig(new(big.Int).Add(sei(30), big.NewInt(1)))
		}},
		{"self_delegation worth no power", func(m doc) {
			stake(m, 0)["self_delegation"] = hexutil.EncodeBig(big.NewInt(1_000_000_000_000))
			stake(m, 0)["min_self_delegation"] = hexutil.EncodeBig(big.NewInt(1_000_000_000_000))
		}},
		{"zero min_self_delegation", func(m doc) { stake(m, 0)["min_self_delegation"] = "0x0" }},
		{"min_self_delegation above self_delegation", func(m doc) { stake(m, 0)["min_self_delegation"] = hexutil.EncodeBig(sei(31)) }},
		{"shared operator", func(m doc) { stake(m, 1)["operator"] = stake(m, 0)["operator"] }},
		{"params null", func(m doc) { m["evm_staking"] = doc{"params": nil} }},
		{"empty params", func(m doc) { m["evm_staking"] = doc{"params": doc{}} }},
		{"params", func(m doc) { params(m) }},
		{"params without the enforcement threshold", func(m doc) { delete(params(m), "max_voting_power_enforcement_threshold") }},
		{"zero enforcement threshold", func(m doc) { params(m)["max_voting_power_enforcement_threshold"] = "0x0" }},
		{"negative unbonding_time", func(m doc) { params(m)["unbonding_time"] = "-1h" }},
		{"unbonding_time below a second", func(m doc) { params(m)["unbonding_time"] = "0.5s" }},
		{"unbonding_time in nanoseconds", func(m doc) { params(m)["unbonding_time"] = "3600000000000" }},
		{"unbonding_time as a number", func(m doc) { params(m)["unbonding_time"] = 3600 }},
		{"unbonding_time null", func(m doc) { params(m)["unbonding_time"] = nil }},
		{"zero max_validators", func(m doc) { params(m)["max_validators"] = 0 }},
		{"max_validators below the validators", func(m doc) { params(m)["max_validators"] = 1 }},
		{"max_validators as a string", func(m doc) { params(m)["max_validators"] = "35" }},
		{"fractional max_validators", func(m doc) { params(m)["max_validators"] = 1.5 }},
		{"zero max_entries", func(m doc) { params(m)["max_entries"] = 0 }},
		{"zero max_voting_power_ratio", func(m doc) { params(m)["max_voting_power_ratio"] = "0x0" }},
		{"max_voting_power_ratio of one", func(m doc) { params(m)["max_voting_power_ratio"] = "0xde0b6b3a7640000" }},
		{"max_voting_power_ratio above one", func(m doc) { params(m)["max_voting_power_ratio"] = "0xde0b6b3a7640001" }},
		{"evm_alloc short of a self_delegation", func(m doc) {
			m["evm_alloc"].(doc)[stake(m, 0)["operator"].(string)] = hexutil.EncodeBig(sei(29))
		}},
		{"evm_alloc without an operator", func(m doc) { delete(m["evm_alloc"].(doc), stake(m, 0)["operator"].(string)) }},
		{"no evm_alloc", func(m doc) { delete(m, "evm_alloc") }},
		{"evm_alloc operator as an account object", func(m doc) { operatorAccount(m, doc{"balance": hexutil.EncodeBig(sei(35)), "nonce": "0x1"}) }},
		{"evm_alloc account names in upper case", func(m doc) { operatorAccount(m, doc{"BALANCE": hexutil.EncodeBig(sei(35)), "Nonce": "0x1"}) }},
		{"evm_alloc operator balance null", func(m doc) { operatorAccount(m, doc{"balance": nil, "nonce": "0x1"}) }},
		{"evm_alloc account with an unknown field", func(m doc) { operatorAccount(m, doc{"balance": hexutil.EncodeBig(sei(35)), "bal": "0x1"}) }},
		{"evm_alloc nonce with a leading zero", func(m doc) { operatorAccount(m, doc{"balance": hexutil.EncodeBig(sei(35)), "nonce": "0x01"}) }},
		{"evm_alloc storage slot of 31 bytes", func(m doc) {
			operatorAccount(m, doc{"balance": hexutil.EncodeBig(sei(35)), "storage": doc{"0x" + strings.Repeat("00", 31): "0x" + strings.Repeat("00", 32)}})
		}},
		{"evm_alloc sets the history contract", func(m doc) { m["evm_alloc"].(doc)["0x0000F90827F1C53a10cb7A02335B175320002935"] = doc{"code": "0x00"} }},
		{"unknown evm_stake field", func(m doc) { stake(m, 0)["commission"] = "0x1" }},
		{"unknown params field", func(m doc) { params(m)["bond_denom"] = "usei" }},
	}
	// Edits of the text, for the forms a map cannot hold: repeated and
	// case-folded member names.
	member := func(name, value string) func(string) string {
		return func(text string) string { return text[:len(text)-1] + `,"` + name + `":` + value + "}" }
	}
	edits := []struct {
		name string
		edit func(string) string
	}{
		{"names in upper case", func(text string) string {
			return strings.NewReplacer(`"validators":`, `"VALIDATORS":`, `"evm_staking":`, `"Evm_Staking":`, `"evm_alloc":`, `"EVM_ALLOC":`).Replace(text)
		}},
		{"kelvin sign in validator_key", func(text string) string {
			return strings.ReplaceAll(text, `"validator_key":`, `"validator_\u212aey":`)
		}},
		{"evm_staking null then an empty object", member("evm_staking", `null,"evm_staking":{}`)},
		{"evm_staking null last", member("evm_staking", "null")},
		{"evm_chain_id null keeps it", member("evm_chain_id", "null")},
		{"evm_chain_id repeated in upper case", member("EVM_CHAIN_ID", "0")},
		{"evm_alloc null then more accounts", member("evm_alloc", `null,"evm_alloc":{"0x00000000000000000000000000000000c0ffee00":"0x1"}`)},
		{"evm_alloc null last", member("evm_alloc", "null")},
		{"validators repeated with fewer", func(text string) string {
			return member("validators", `[{}]`)(text)
		}},
		{"validators null", member("validators", "null")},
		{"evm_governance params null keeps them", member("evm_governance", `{"params":null}`)},
	}
	texts := make([]struct {
		name string
		text []byte
	}, 0, len(mutations)+len(edits))
	for _, mu := range mutations {
		var m doc
		if err := json.Unmarshal(raw, &m); err != nil {
			panic(err)
		}
		mu.mutate(m)
		text, err := json.Marshal(m)
		if err != nil {
			panic(err)
		}
		texts = append(texts, struct {
			name string
			text []byte
		}{mu.name, text})
	}
	for _, e := range edits {
		texts = append(texts, struct {
			name string
			text []byte
		}{e.name, []byte(e.edit(string(raw)))})
	}
	var cases []tcase
	for _, t := range texts {
		text := t.text
		fc, err := loadAutobahn(string(text))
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
		cases = append(cases, tcase{Name: "staking-config/" + t.name, Input: input{AutobahnConfig: string(text)}, Output: o})
	}
	return cases
}

// protocolAccountInAlloc returns an error when fc's evm_alloc sets a protocol
// account, which makes a node panic as it builds its executor.
func protocolAccountInAlloc(fc *config.AutobahnFileConfig) error {
	alloc, _ := fc.EVMGenesisAlloc().Get()
	for addr := range evmonly.ProtocolAccounts() {
		if _, ok := alloc[addr]; ok {
			return fmt.Errorf("genesis alloc sets protocol account %s", addr)
		}
	}
	return nil
}
