// Prints seeded random calls to the evmonly staking precompile, each followed
// by its block's EndBlock, with what each returned, logged, failed and
// changed: the vectors in crates/axion-gov/tests/testdata/staking_calls.json.
// Run with parity/run.sh.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"maps"
	"math/big"
	"math/rand"
	"os"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"

	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles"
	chainparams "github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/params"
	"github.com/sei-protocol/sei-chain/giga/evmonly/precompiles/staking"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
)

const second = uint64(1_000_000_000)

const day = 24 * 60 * 60 * second

// epochBlocks is how many blocks each epoch of the generated calls has, so
// that EndBlock also snapshots the bonded set.
const epochBlocks = 25

// gasLimit is the block gas limit of every generated block.
const gasLimit = 30_000_000

// stagedWorkSlot is the slot of staking's staged work, and stagedWorkPresets
// the values a call may find there: either side of the free work, of its
// first doubling, and of the quarter-block ceiling.
const stagedWorkSlot = 25

var stagedWorkPresets = []uint64{9_999, 10_000, 11_999, 12_000, 30_000, 1 << 32}

// queueBounds are the bounds slots of the unbonding, redelegation, validator
// and staged queues.
var queueBounds = []int64{14, 16, 18, 21}

var (
	val1  = common.HexToAddress("0x0000000000000000000000000000000000000a01")
	val2  = common.HexToAddress("0x0000000000000000000000000000000000000a02")
	val3  = common.HexToAddress("0x0000000000000000000000000000000000000a03")
	alice = common.HexToAddress("0x00000000000000000000000000000000000a11ce")
	bob   = common.HexToAddress("0x0000000000000000000000000000000000000b0b")
	carol = common.HexToAddress("0x00000000000000000000000000000000000ca201")

	validators = []common.Address{val1, val2, val3}
	callers    = []common.Address{alice, bob, carol, val1, val2, val3}
	targets    = []common.Address{val1, val2, val3, val1, val2, val3, alice, bob, carol}
	usei       = big.NewInt(1_000_000_000_000)
	sei        = new(big.Int).Mul(usei, big.NewInt(1_000_000))
	percent    = new(big.Int).Div(sei, big.NewInt(100))
)

type memState struct {
	balances map[common.Address]*big.Int
	storage  map[common.Address]map[common.Hash]common.Hash
	logs     []*ethtypes.Log
	snaps    []*memState
}

func newMemState() *memState {
	return &memState{balances: map[common.Address]*big.Int{}, storage: map[common.Address]map[common.Hash]common.Hash{}}
}

func (m *memState) copyState() *memState {
	c := newMemState()
	for a, b := range m.balances {
		c.balances[a] = new(big.Int).Set(b)
	}
	for a, s := range m.storage {
		c.storage[a] = maps.Clone(s)
	}
	c.logs = slices.Clone(m.logs)
	return c
}

func (m *memState) GetBalance(a common.Address) *big.Int {
	if b, ok := m.balances[a]; ok {
		return new(big.Int).Set(b)
	}
	return new(big.Int)
}

func (m *memState) AddBalance(a common.Address, v *big.Int) {
	m.balances[a] = new(big.Int).Add(m.GetBalance(a), v)
}

func (m *memState) SubBalance(a common.Address, v *big.Int) error {
	b := m.GetBalance(a)
	if b.Cmp(v) < 0 {
		return errors.New("insufficient balance")
	}
	m.balances[a] = b.Sub(b, v)
	return nil
}

func (m *memState) GetNonce(common.Address) uint64  { return 0 }
func (m *memState) SetNonce(common.Address, uint64) {}
func (m *memState) GetCode(common.Address) []byte   { return nil }
func (m *memState) Failed() bool                    { return false }
func (m *memState) AddLog(l *ethtypes.Log)          { m.logs = append(m.logs, l) }
func (m *memState) GetState(a common.Address, k common.Hash) common.Hash {
	return m.storage[a][k]
}

func (m *memState) SetState(a common.Address, k, v common.Hash) {
	if m.storage[a] == nil {
		m.storage[a] = map[common.Hash]common.Hash{}
	}
	if v == (common.Hash{}) {
		delete(m.storage[a], k)
		return
	}
	m.storage[a][k] = v
}

func (m *memState) Snapshot() int {
	m.snaps = append(m.snaps, m.copyState())
	return len(m.snaps) - 1
}

func (m *memState) RevertToSnapshot(id int) {
	s := m.snaps[id]
	m.balances, m.storage, m.logs, m.snaps = s.balances, s.storage, s.logs, m.snaps[:id]
}

type slot struct {
	Address common.Address `json:"address"`
	Key     common.Hash    `json:"key"`
	Value   common.Hash    `json:"value"`
}

type balance struct {
	Address common.Address `json:"address"`
	Balance *hexutil.Big   `json:"balance"`
}

type state struct {
	Storage  []slot    `json:"storage"`
	Balances []balance `json:"balances"`
}

type log struct {
	Address common.Address `json:"address"`
	Topics  []common.Hash  `json:"topics"`
	Data    hexutil.Bytes  `json:"data"`
}

type call struct {
	Number       uint64         `json:"number"`
	UnixNano     uint64         `json:"unixNano"`
	Caller       common.Address `json:"caller"`
	Fund         *hexutil.Big   `json:"fund"`
	Value        *hexutil.Big   `json:"value"`
	ReadOnly     bool           `json:"readOnly"`
	DelegateCall bool           `json:"delegateCall"`
	// CreateValidatorDisabled turns CreateValidatorEnabled off for the call.
	CreateValidatorDisabled bool          `json:"createValidatorDisabled,omitempty"`
	Input                   hexutil.Bytes `json:"input"`
	Outcome                 string        `json:"outcome"`
	Output                  hexutil.Bytes `json:"output"`
	Error                   string        `json:"error"`
	Logs                    []log         `json:"logs"`
	Changed                 state         `json:"changed"`
	// Unmetered calls run with no gas meter.
	Unmetered bool `json:"unmetered,omitempty"`
	// StagingGas is the gas the call charged through its meter.
	StagingGas uint64 `json:"stagingGas,omitempty"`
	// StagedWork, when set, is written to staking's staged work before the
	// call, so the call meets the surcharge past the free work.
	StagedWork *uint64 `json:"stagedWork,omitempty"`
	// Epoch is the epoch the block is in, which only EndBlock is given.
	Epoch uint64 `json:"epoch"`
	// ClosingEpoch is the epoch the block closes, if it closes one.
	ClosingEpoch *uint64 `json:"closingEpoch,omitempty"`
	// Tamper is done to the state for the block's EndBlock alone, so EndBlock
	// meets its failure paths: each slot is overwritten and each balance is
	// taken from its account before EndBlock, and both are put back after it.
	Tamper state `json:"tamper"`
	// EndBlockFailures and EndBlockChanged are what the block's EndBlock
	// reported and changed after the call.
	EndBlockFailures []string `json:"endBlockFailures"`
	EndBlockChanged  state    `json:"endBlockChanged"`
}

type vectors struct {
	Params chainparams.Staking `json:"params"`
	Pre    state               `json:"pre"`
	Calls  []call              `json:"calls"`
}

// diff lists every slot and balance that differs between a and b, with b's value.
func diff(a, b *memState) state {
	var d state
	for _, addr := range sortedKeys(a.storage, b.storage) {
		for _, k := range sortedKeys(a.storage[addr], b.storage[addr]) {
			if v := b.storage[addr][k]; a.storage[addr][k] != v {
				d.Storage = append(d.Storage, slot{addr, k, v})
			}
		}
	}
	for _, addr := range sortedKeys(a.balances, b.balances) {
		if v := b.GetBalance(addr); a.GetBalance(addr).Cmp(v) != 0 {
			d.Balances = append(d.Balances, balance{addr, (*hexutil.Big)(v)})
		}
	}
	return d
}

func sortedKeys[K interface {
	comparable
	Bytes() []byte
}, V any](a, b map[K]V) []K {
	keys := slices.Collect(maps.Keys(a))
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(x, y K) int { return bytes.Compare(x.Bytes(), y.Bytes()) })
	return keys
}

func main() {
	seed := flag.Int64("seed", 11, "seed for the generated calls")
	count := flag.Int("count", 600, "number of calls")
	flag.Parse()
	rng := rand.New(rand.NewSource(*seed))
	pick := func(xs []common.Address) common.Address { return xs[rng.Intn(len(xs))] }
	amount := func() *big.Int {
		switch rng.Intn(12) {
		case 0:
			return new(big.Int)
		case 11:
			return new(big.Int).Mul(sei, big.NewInt(rng.Int63n(300)+150))
		case 1:
			return big.NewInt(rng.Int63n(1_000_000) + 1)
		case 2:
			return new(big.Int).Mul(usei, big.NewInt(rng.Int63n(5_000_000)+1))
		default:
			return new(big.Int).Mul(sei, big.NewInt(rng.Int63n(12)+1))
		}
	}

	params := chainparams.Staking{
		UnbondingTime:                      100 * second,
		MaxValidators:                      2,
		MaxEntries:                         3,
		MaxVotingPowerRatio:                big.NewInt(900_000_000_000_000_000),
		MaxVotingPowerEnforcementThreshold: big.NewInt(200),
	}
	create, edit := validatorMethods(&params)
	st := newMemState()
	block := precompiles.BlockContext{Number: 1, UnixNano: 1_700_000_000 * second, GasLimit: gasLimit}
	p := staking.Precompile{}
	must(staking.SetParams(st, params))
	for i, op := range validators {
		self := new(big.Int).Mul(sei, big.NewInt(int64(30-10*i)))
		st.AddBalance(op, self)
		must(p.AddGenesisValidator(block, st, staking.GenesisValidator{
			Operator:          op,
			ConsensusPubkey:   common.BytesToHash(op[:]),
			SelfDelegation:    self,
			MinSelfDelegation: new(big.Int).Set(sei),
		}))
	}
	if failures, err := p.EndBlock(block, st); err != nil || len(failures) > 0 {
		panic(errors.Join(append(failures, err)...))
	}
	out := vectors{Params: params, Pre: diff(newMemState(), st)}

	retired := []string{
		"delegate(string)", "undelegate(string,uint256)", "redelegate(string,string,uint256)",
		"revokeStakingAuthorization(address)", "validator(string)", "historicalInfo(int64)",
	}
	if create != "" {
		retired = append(retired, "createValidator(string,string,string,string,string,uint256)", "editValidator(string,string,uint256)")
	}
	for range *count {
		block.Number++
		block.UnixNano += uint64(rng.Intn(30)+1)*second + uint64(rng.Int63n(int64(second)))
		if rng.Intn(60) == 0 {
			block.UnixNano += day
		}
		c := call{Number: block.Number, UnixNano: block.UnixNano, Caller: pick(callers), Fund: (*hexutil.Big)(new(big.Int)), Value: (*hexutil.Big)(new(big.Int))}
		c.Epoch = (block.Number - 1) / epochBlocks
		block.Epoch, block.ClosingEpoch = utils.Some(c.Epoch), utils.None[uint64]()
		if block.Number%epochBlocks == 0 {
			epoch := c.Epoch
			block.ClosingEpoch, c.ClosingEpoch = utils.Some(epoch), &epoch
		}
		var input []byte
		kind := rng.Intn(16)
		if create == "" && kind >= 12 {
			kind = 15 // g2 has neither validator method.
		}
		switch kind {
		case 0, 1, 2, 3:
			v := amount()
			c.Fund, c.Value = (*hexutil.Big)(v), (*hexutil.Big)(v)
			input = pack(staking.DelegateMethod, pick(targets))
		case 4, 5, 6:
			input = pack(staking.UndelegateMethod, pick(targets), amount())
		case 7, 8:
			input = pack(staking.RedelegateMethod, pick(targets), pick(targets), amount())
		case 9, 10, 11:
			input = query(rng, pick)
		case 12, 13:
			v := amount()
			c.Fund, c.Value = (*hexutil.Big)(v), (*hexutil.Big)(v)
			input = createValidator(rng, create)
			c.CreateValidatorDisabled = rng.Intn(10) == 0
		case 14:
			input = editValidator(rng, edit)
		default:
			input = malformed(rng, retired)
			if rng.Intn(2) == 0 {
				v := new(big.Int).Set(sei)
				c.Fund, c.Value = (*hexutil.Big)(v), (*hexutil.Big)(v)
			}
		}
		c.ReadOnly, c.DelegateCall, c.Unmetered = rng.Intn(40) == 0, rng.Intn(40) == 0, rng.Intn(40) == 0
		c.Input = input
		if rng.Intn(8) == 0 {
			work := stagedWorkPresets[rng.Intn(len(stagedWorkPresets))]
			c.StagedWork = &work
			st.SetState(staking.Address, common.BigToHash(big.NewInt(stagedWorkSlot)), common.BigToHash(new(big.Int).SetUint64(work)))
		}
		if c.CreateValidatorDisabled {
			setCreateValidatorEnabled(st, false)
		}
		run(p, block, st, &c)
		if c.CreateValidatorDisabled {
			setCreateValidatorEnabled(st, true)
		}
		switch rng.Intn(40) {
		case 0:
			seize(st, &c, staking.BondedEscrow)
		case 1, 2:
			seize(st, &c, staking.NotBondedEscrow)
		case 3:
			corrupt(st, &c, rng)
		}
		endBlock(p, block, st, &c)
		out.Calls = append(out.Calls, c)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	must(enc.Encode(out))
}

func run(p staking.Precompile, block precompiles.BlockContext, st *memState, c *call) {
	before := st.copyState()
	st.AddBalance(c.Caller, c.Fund.ToInt())
	snap := st.Snapshot()
	must(st.SubBalance(c.Caller, c.Value.ToInt()))
	st.AddBalance(staking.Address, c.Value.ToInt())
	logs := len(st.logs)
	// Calls read the epoch from staking's storage, not from the block.
	block.Epoch, block.ClosingEpoch = utils.None[uint64](), utils.None[uint64]()
	gas := &meter{}
	var m precompiles.GasMeter = gas
	if c.Unmetered {
		m = nil
	}
	output, err := p.Run(&precompiles.Context{
		Caller:        c.Caller,
		Address:       staking.Address,
		ApparentValue: c.Value.ToInt(),
		ReadOnly:      c.ReadOnly,
		DelegateCall:  c.DelegateCall,
		GasRemaining:  1 << 40,
		Gas:           m,
		Block:         block,
		State:         st,
		Logs:          st,
	}, c.Input)
	switch {
	case err == nil:
		c.Outcome = "return"
		for _, l := range st.logs[logs:] {
			c.Logs = append(c.Logs, log{l.Address, l.Topics, l.Data})
		}
	case errors.Is(err, vm.ErrExecutionReverted):
		c.Outcome = "revert"
		st.RevertToSnapshot(snap)
	default:
		c.Outcome, c.Error = "halt", err.Error()
		st.RevertToSnapshot(snap)
	}
	st.snaps = nil
	c.StagingGas = gas.used
	c.Output = output
	c.Changed = diff(before, st)
}

// seize has the call's EndBlock run with escrow empty.
func seize(st *memState, c *call, escrow common.Address) {
	if b := st.GetBalance(escrow); b.Sign() > 0 {
		c.Tamper.Balances = append(c.Tamper.Balances, balance{escrow, (*hexutil.Big)(b)})
	}
}

// corrupt has the call's EndBlock run with one queue's head past its tail. A
// queue's bounds slot holds its head in the low 8 bytes and its tail above it.
func corrupt(st *memState, c *call, rng *rand.Rand) {
	bounds := common.BigToHash(big.NewInt(queueBounds[rng.Intn(len(queueBounds))]))
	v := st.GetState(staking.Address, bounds).Big()
	tail := new(big.Int).Rsh(v, 64)
	tail.SetUint64(tail.Uint64())
	v.Rsh(v, 64).Lsh(v, 64).Or(v, tail.Add(tail, big.NewInt(1)))
	c.Tamper.Storage = append(c.Tamper.Storage, slot{staking.Address, bounds, common.BigToHash(v)})
}

func endBlock(p staking.Precompile, block precompiles.BlockContext, st *memState, c *call) {
	restore := make([]common.Hash, len(c.Tamper.Storage))
	for i, s := range c.Tamper.Storage {
		restore[i] = st.GetState(s.Address, s.Key)
	}
	for _, b := range c.Tamper.Balances {
		must(st.SubBalance(b.Address, b.Balance.ToInt()))
	}
	for _, s := range c.Tamper.Storage {
		st.SetState(s.Address, s.Key, s.Value)
	}
	before := st.copyState()
	failures, err := p.EndBlock(block, st)
	must(err)
	for _, f := range failures {
		c.EndBlockFailures = append(c.EndBlockFailures, f.Error())
	}
	st.snaps = nil
	c.EndBlockChanged = diff(before, st)
	for _, b := range c.Tamper.Balances {
		st.AddBalance(b.Address, b.Balance.ToInt())
	}
	for i, s := range c.Tamper.Storage {
		st.SetState(s.Address, s.Key, restore[i])
	}
}

// meter charges a call's gas from an unbounded supply, recording what it used.
type meter struct{ used uint64 }

func (m *meter) UseGas(gas uint64) bool {
	m.used += gas
	return true
}

// query returns a call to one of staking's queries, with arguments that
// sometimes name nothing or page past the end.
func query(rng *rand.Rand, pick func([]common.Address) common.Address) []byte {
	accounts := append(slices.Clone(callers), bob, common.Address{})
	key := func() []byte {
		switch rng.Intn(6) {
		case 0:
			return []byte{1, 2, 3}
		case 1:
			return binary.BigEndian.AppendUint64(nil, uint64(rng.Intn(4)))
		case 2:
			return binary.BigEndian.AppendUint64(nil, uint64(rng.Intn(700)))
		default:
			return nil
		}
	}
	switch rng.Intn(11) {
	case 0:
		return pack(staking.DelegationMethod, pick(accounts), pick(targets))
	case 1:
		return pack(staking.ValidatorMethod, pick(targets))
	case 2:
		return pack(staking.ValidatorsMethod, uint8(rng.Intn(5)), key())
	case 3:
		return pack(staking.ValidatorDelegationsMethod, pick(targets), key())
	case 4:
		return pack(staking.DelegatorDelegationsMethod, pick(accounts), key())
	case 5:
		return pack(staking.DelegatorValidatorMethod, pick(accounts), pick(targets))
	case 6:
		return pack(staking.DelegatorValidatorsMethod, pick(accounts), key())
	case 7:
		return pack(staking.UnbondingDelegationMethod, pick(accounts), pick(targets))
	case 8:
		return pack(staking.StagedOperationsMethod, pick(accounts), key())
	case 9:
		return pack(staking.PoolMethod)
	default:
		return pack(staking.ParamsMethod)
	}
}

// setCreateValidatorEnabled sets the CreateValidatorEnabled param as a passed
// gov proposal would.
func setCreateValidatorEnabled(st *memState, on bool) {
	var v [32]byte
	if on {
		v[31] = 1
	}
	must(chainparams.Apply(st, []chainparams.Change{{Subspace: "staking", Key: "CreateValidatorEnabled", Value: v[:]}}))
}

// pubkey returns a consensus key that is sometimes zero or a genesis
// validator's.
func pubkey(rng *rand.Rand) common.Hash {
	switch rng.Intn(5) {
	case 0:
		return common.Hash{}
	case 1:
		return common.BytesToHash(validators[rng.Intn(len(validators))][:])
	default:
		return common.BigToHash(big.NewInt(int64(0x1000 + rng.Intn(6))))
	}
}

// description returns a description whose fields are sometimes empty, one
// byte over their limit, or, for an edit, DO_NOT_MODIFY.
func description(rng *rand.Rand, edit bool) staking.Description {
	field := func(name string, limit int) string {
		switch rng.Intn(8) {
		case 0, 1:
			return ""
		case 2:
			if rng.Intn(4) == 0 {
				return strings.Repeat("x", limit+1)
			}
			return strings.Repeat("x", limit)
		case 3, 4:
			if edit {
				return "[do-not-modify]"
			}
		}
		return name
	}
	return staking.Description{
		Moniker:         field("moniker", 70),
		Identity:        field("identity", 3000),
		Website:         field("website", 140),
		SecurityContact: field("security", 140),
		Details:         field("details", 280),
	}
}

// createValidator returns a createValidator call whose arguments are mostly
// valid.
func createValidator(rng *rand.Rand, method string) []byte {
	maxRate := new(big.Int).Mul(percent, big.NewInt(rng.Int63n(30)+1))
	under := func() *big.Int {
		if rng.Intn(5) == 0 {
			return rate(rng)
		}
		return new(big.Int).Rand(rng, new(big.Int).Add(maxRate, big.NewInt(1)))
	}
	if rng.Intn(5) == 0 {
		maxRate = rate(rng)
	}
	minimum := new(big.Int).Set(sei)
	if rng.Intn(4) == 0 {
		minimum = minSelf(rng)
	}
	return pack(method, pubkey(rng), description(rng, false), under(), maxRate, under(), minimum)
}

// editValidator returns an editValidator call that mostly keeps the
// minimum self-delegation and keeps or nudges the commission rate.
func editValidator(rng *rand.Rand, method string) []byte {
	r, minimum := abi.MaxUint256, new(big.Int)
	switch rng.Intn(6) {
	case 0, 1:
		r = new(big.Int).Mul(percent, big.NewInt(rng.Int63n(3)))
	case 2:
		r = rate(rng)
	}
	if rng.Intn(3) == 0 {
		minimum = minSelf(rng)
	}
	return pack(method, description(rng, true), r, minimum)
}

// rate returns a 1e18-scaled commission rate, sometimes over one or
// KEEP_COMMISSION_RATE.
func rate(rng *rand.Rand) *big.Int {
	switch rng.Intn(10) {
	case 0:
		return new(big.Int).Add(sei, big.NewInt(1))
	case 1:
		return abi.MaxUint256
	case 2:
		return new(big.Int).Set(sei)
	default:
		return new(big.Int).Mul(percent, big.NewInt(rng.Int63n(25)))
	}
}

// minSelf returns a minimum self-delegation, sometimes zero, not whole usei,
// or above any self-delegation.
func minSelf(rng *rand.Rand) *big.Int {
	switch rng.Intn(6) {
	case 0:
		return new(big.Int)
	case 1:
		return big.NewInt(1)
	case 2:
		return new(big.Int).Mul(sei, big.NewInt(500))
	default:
		return new(big.Int).Mul(sei, big.NewInt(rng.Int63n(4)+1))
	}
}

func pack(method string, args ...interface{}) []byte {
	input, err := staking.ABI.Pack(method, args...)
	must(err)
	return input
}

// malformed returns a call sei-chain must refuse or decode leniently.
func malformed(rng *rand.Rand, retired []string) []byte {
	valid := pack(staking.UndelegateMethod, val1, new(big.Int).Set(sei))
	switch rng.Intn(6) {
	case 0:
		return valid[:rng.Intn(len(valid))]
	case 1:
		return append(valid, make([]byte, rng.Intn(40)+1)...)
	case 2:
		dirty := slices.Clone(valid)
		dirty[4+rng.Intn(12)] = 0xff
		return dirty
	case 3:
		return []byte{0xde, 0xad, 0xbe, 0xef, 0}
	case 4:
		return pack(staking.DelegateMethod, common.Address{})
	default:
		sig := retired[rng.Intn(len(retired))]
		for _, m := range staking.ABI.Methods {
			if m.Sig == sig {
				args := make([]interface{}, len(m.Inputs))
				for i, in := range m.Inputs {
					args[i] = zero(in.Type)
				}
				data, err := m.Inputs.Pack(args...)
				must(err)
				return append(slices.Clone(m.ID), data...)
			}
		}
		panic(sig)
	}
}

func zero(t abi.Type) interface{} {
	switch t.T {
	case abi.StringTy:
		return "seivaloper1"
	case abi.AddressTy:
		return bob
	case abi.IntTy:
		return int64(1)
	default:
		return big.NewInt(1)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
