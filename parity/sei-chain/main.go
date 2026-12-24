// Command sei-chain runs EVM-only blocks through sei-chain's giga/evmonly
// executor and writes each case with sei-chain's output, for axion-parity to
// compare against Axion.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/sei-protocol/sei-chain/giga/apphash"
	"github.com/sei-protocol/sei-chain/giga/apphash/receipthash"
	"github.com/sei-protocol/sei-chain/giga/evmonly"
	gigatypes "github.com/sei-protocol/sei-chain/sei-db/state_db/giga/types"
	abevm "github.com/sei-protocol/sei-chain/sei-tendermint/autobahn/evm"
	"github.com/sei-protocol/sei-chain/sei-tendermint/libs/utils"
)

type file struct {
	SeiChain string  `json:"sei_chain"`
	Cases    []tcase `json:"cases"`
}

type tcase struct {
	Name   string  `json:"name"`
	Input  input   `json:"input"`
	Output *output `json:"output,omitempty"`
}

type input struct {
	ChainID          uint64    `json:"chain_id"`
	Fork             string    `json:"fork"`
	OsakaTime        *uint64   `json:"osaka_time,omitempty"`
	SeiAmsterdamTime *uint64   `json:"sei_amsterdam_time,omitempty"`
	Context          blockCtx  `json:"context"`
	PreState []account `json:"pre_state"`
	Txs      []string  `json:"txs"`
	// Cut says that txs are the transactions of the lane blocks, not yet in
	// canonical order.
	Cut bool `json:"cut,omitempty"`
	// Autobahn is the sei-chain fixture config whose custom precompiles run the block.
	Autobahn string `json:"autobahn,omitempty"`
	// Genesis is the Axion-native genesis.json encoding the same chain for axion-parity.
	Genesis string `json:"genesis,omitempty"`
}

type blockCtx struct {
	Number     uint64 `json:"number"`
	Timestamp  uint64 `json:"timestamp"`
	GasLimit   uint64 `json:"gas_limit"`
	Coinbase   string `json:"coinbase"`
	BaseFee    string `json:"base_fee"`
	Prevrandao string `json:"prevrandao"`
	ParentHash string `json:"parent_hash"`
	// Epoch and ClosingEpoch are the consensus epoch the block is in and the
	// one it closes, which staking's EndBlock reads.
	Epoch        *uint64 `json:"epoch,omitempty"`
	ClosingEpoch *uint64 `json:"closing_epoch,omitempty"`
}

type account struct {
	Address string `json:"address"`
	Balance string `json:"balance"`
	Nonce   uint64 `json:"nonce"`
	Code    string `json:"code"`
	Storage []slot `json:"storage"`
}

type slot struct {
	Slot  string `json:"slot"`
	Value string `json:"value"`
}

type output struct {
	Valid       bool       `json:"valid"`
	Error       string     `json:"error,omitempty"`
	GasUsed     uint64     `json:"gas_used"`
	PostState   []account  `json:"post_state"`
	Receipts    []*receipt `json:"receipts"`
	ReceiptHash string     `json:"receipt_hash,omitempty"`
	AppHash     string     `json:"app_hash,omitempty"`
}

type receipt struct {
	Type              uint8      `json:"type"`
	TransactionIndex  uint       `json:"transaction_index"`
	Status            uint64     `json:"status"`
	GasUsed           uint64     `json:"gas_used"`
	CumulativeGasUsed uint64     `json:"cumulative_gas_used"`
	EffectiveGasPrice string     `json:"effective_gas_price"`
	ContractAddress   *string    `json:"contract_address"`
	Logs              []logEntry `json:"logs"`
	Bloom             string     `json:"bloom"`
}

type logEntry struct {
	Address string   `json:"address"`
	Topics  []string `json:"topics"`
	Data    string   `json:"data"`
}

func main() {
	vectors := flag.String("vectors", "", "specs 03-evm-only-execution.json whose inputs to include")
	seed := flag.Int64("seed", 1, "seed for generated cases")
	count := flag.Int("count", 200, "number of generated cases")
	stakingChains := flag.Int("staking-chains", 12, "number of generated chains that run EVM-only staking")
	ref := flag.String("ref", "", "sei-chain commit, recorded in the output")
	out := flag.String("out", "", "output file")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out is required")
	}
	var cases []tcase
	if *vectors != "" {
		raw, err := os.ReadFile(*vectors)
		if err != nil {
			log.Fatal(err)
		}
		var doc file
		if err := json.Unmarshal(raw, &doc); err != nil {
			log.Fatalf("parse %s: %v", *vectors, err)
		}
		for _, c := range doc.Cases {
			cases = append(cases, tcase{Name: "specs/" + c.Name, Input: c.Input})
		}
	}
	cases = append(cases, generate(*seed, *count)...)
	cases = append(cases, forkScheduleCases()...)
	cases = append(cases, stakingCases(*seed, *stakingChains)...)
	cases = append(cases, firstBlockCase())
	for i := range cases {
		if cases[i].Output != nil {
			continue
		}
		o, err := run(cases[i].Input)
		if err != nil {
			log.Fatalf("%s: %v", cases[i].Name, err)
		}
		cases[i].Output = o
	}
	raw, err := json.MarshalIndent(file{SeiChain: *ref, Cases: cases}, "", " ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

// readOnlyStore lets the executor read the in-memory state without committing
// to it; run applies the change set itself.
type readOnlyStore struct{ *evmonly.MemoryStore }

func (readOnlyStore) CommitStateChanges(int64, *gigatypes.StateChangeSet) error { return nil }

func run(in input) (*output, error) {
	chainCfg := evmonly.DefaultChainConfig()
	chainCfg.ChainID = new(big.Int).SetUint64(in.ChainID)
	if in.OsakaTime != nil || in.SeiAmsterdamTime != nil {
		chainCfg.OsakaTime = in.OsakaTime
		chainCfg.SeiAmsterdamTime = in.SeiAmsterdamTime
	} else {
		switch in.Fork {
		case "prague":
			chainCfg.OsakaTime = nil
			chainCfg.SeiAmsterdamTime = nil
		case "osaka":
			zero := uint64(0)
			chainCfg.OsakaTime = &zero
			chainCfg.SeiAmsterdamTime = nil
		case "sei-amsterdam":
		default:
			return nil, fmt.Errorf("unsupported fork %q", in.Fork)
		}
	}
	state := evmonly.NewMemoryState()
	addresses := map[common.Address]map[common.Hash]struct{}{}
	for _, a := range in.PreState {
		addr := common.HexToAddress(a.Address)
		balance, ok := new(big.Int).SetString(a.Balance, 10)
		if !ok {
			return nil, fmt.Errorf("bad balance %q", a.Balance)
		}
		code, err := hexutil.Decode(a.Code)
		if err != nil {
			return nil, err
		}
		state.SetBalance(addr, balance)
		state.SetNonce(addr, a.Nonce)
		state.SetCode(addr, code)
		addresses[addr] = map[common.Hash]struct{}{}
		for _, s := range a.Storage {
			key := common.HexToHash(s.Slot)
			state.SetState(addr, key, common.HexToHash(s.Value))
			addresses[addr][key] = struct{}{}
		}
	}
	txs := make([]abevm.RawTx, len(in.Txs))
	for i, tx := range in.Txs {
		raw, err := hexutil.Decode(tx)
		if err != nil {
			return nil, err
		}
		txs[i] = raw
	}
	receipts := evmonly.NewMemoryReceiptStore()
	cfg := evmonly.Config{
		ChainConfig:          chainCfg,
		DisableGasPriceCheck: true,
	}
	opts := []evmonly.Option{
		evmonly.WithStore(readOnlyStore{evmonly.NewMemoryStore(state)}),
		evmonly.WithReceiptStore(receipts),
	}
	var alloc map[common.Address]evmonly.GenesisAccount
	if in.Autobahn != "" {
		fc, err := loadAutobahn(in.Autobahn)
		if err != nil {
			return nil, err
		}
		if cfg.CustomPrecompiles, err = customPrecompiles(fc); err != nil {
			return nil, err
		}
		alloc = genesisAlloc(fc)
	}
	// A chain's first block is 1, and it sets up the protocol accounts and
	// the evm_alloc accounts, as a node does at its initial height.
	if in.Context.Number == 1 {
		opts = append(opts, evmonly.WithGenesisAlloc(1, alloc))
	}
	block := evmonly.BlockContext{
		Number:      in.Context.Number,
		UnixNano:    in.Context.Timestamp * uint64(time.Second),
		GasLimit:    in.Context.GasLimit,
		ChainID:     new(big.Int).SetUint64(in.ChainID),
		BaseFee:     new(big.Int).SetBytes(common.FromHex(in.Context.BaseFee)),
		BlobBaseFee: new(big.Int),
		Coinbase:    common.HexToAddress(in.Context.Coinbase),
		ParentHash:  common.HexToHash(in.Context.ParentHash),
		PrevRandao:  common.HexToHash(in.Context.Prevrandao),
	}
	if e := in.Context.Epoch; e != nil {
		block.Epoch = utils.Some(*e)
	}
	if e := in.Context.ClosingEpoch; e != nil {
		block.ClosingEpoch = utils.Some(*e)
	}
	executor := evmonly.NewExecutor(cfg, opts...)
	defer executor.Close()
	result, err := executeCommitted(context.Background(), executor, evmonly.BlockRequest{
		Context:    block,
		Txs:        txs,
		TxsOrdered: !in.Cut,
	})
	if err != nil {
		return &output{Error: err.Error(), PostState: []account{}, Receipts: []*receipt{}}, nil
	}
	defer result.Release()
	state.ApplyChangeSet(result.ChangeSet)
	for _, change := range result.ChangeSet.Accounts {
		if addresses[common.Address(change.Address)] == nil {
			addresses[common.Address(change.Address)] = map[common.Hash]struct{}{}
		}
	}
	for _, change := range result.ChangeSet.Storage {
		addr := common.Address(change.Address)
		if addresses[addr] == nil {
			addresses[addr] = map[common.Hash]struct{}{}
		}
		addresses[addr][common.Hash(change.Key)] = struct{}{}
	}
	o := &output{Valid: true, GasUsed: result.GasUsed, PostState: []account{}, Receipts: []*receipt{}}
	for addr, keys := range addresses {
		a := account{
			Address: strings.ToLower(addr.Hex()),
			Balance: state.GetBalance(addr).String(),
			Nonce:   state.GetNonce(addr),
			Code:    hexutil.Encode(state.GetCode(addr)),
			Storage: []slot{},
		}
		for key := range keys {
			if value := state.GetState(addr, key); value != (common.Hash{}) {
				a.Storage = append(a.Storage, slot{Slot: key.Hex(), Value: value.Hex()})
			}
		}
		slices.SortFunc(a.Storage, func(x, y slot) int { return strings.Compare(x.Slot, y.Slot) })
		if a.Balance != "0" || a.Nonce != 0 || a.Code != "0x" || len(a.Storage) > 0 {
			o.PostState = append(o.PostState, a)
		}
	}
	slices.SortFunc(o.PostState, func(x, y account) int { return strings.Compare(x.Address, y.Address) })
	// A dropped, removed or rejected transaction is left out of the block: it
	// has no stored receipt, and the stored index counts only the executed
	// transactions.
	o.Receipts = make([]*receipt, len(txs))
	positions := map[common.Hash][]int{}
	for i, raw := range txs {
		hash := crypto.Keccak256Hash(raw)
		positions[hash] = append(positions[hash], i)
	}
	var hashables []receipthash.HashableReceipt
	for i, r := range result.Receipts {
		position := positions[r.TxHash][0]
		positions[r.TxHash] = positions[r.TxHash][1:]
		if result.Txs[i].Rejected {
			continue
		}
		stored, err := loadReceipt(receipts, r.TxHash)
		if err != nil {
			return nil, fmt.Errorf("tx %d: no stored receipt: %w", i, err)
		}
		if stored.BlockNumber != in.Context.Number || stored.Status != uint32(r.Status) || stored.GasUsed != r.GasUsed || stored.CumulativeGasUsed != r.CumulativeGasUsed {
			return nil, fmt.Errorf("tx %d: stored receipt differs from result", i)
		}
		rec := toReceipt(r, result.Txs[i])
		rec.TransactionIndex = uint(stored.TransactionIndex)
		o.Receipts[position] = &rec

		to := utils.None[common.Address]()
		if result.Txs[i].To != nil {
			to = utils.Some(*result.Txs[i].To)
		}
		hr, err := receipthash.ConvertEthReceiptToHashableReceipt(r, result.Txs[i].Sender, to)
		if err != nil {
			return nil, fmt.Errorf("tx %d: hashable receipt: %w", i, err)
		}
		hashables = append(hashables, hr)
	}
	rh := receipthash.ComputeReceiptHash(hashables)
	ah := apphash.NewAppHashData(
		in.ChainID,
		in.Context.Number,
		common.HexToHash(in.Context.ParentHash),
		common.Hash{},
		apphash.BUDHash{},
		rh,
		common.Hash{},
	).AppHash()
	o.ReceiptHash = hexutil.Encode(rh[:])
	o.AppHash = hexutil.Encode(ah[:])
	return o, nil
}

// storedReceipt is what the receipt store keeps of a transaction's receipt.
type storedReceipt struct {
	BlockNumber       uint64
	Status            uint32
	GasUsed           uint64
	CumulativeGasUsed uint64
	TransactionIndex  uint32
}

func toReceipt(r *ethtypes.Receipt, tx evmonly.TxResult) receipt {
	out := receipt{
		Type:              r.Type,
		TransactionIndex:  r.TransactionIndex,
		Status:            r.Status,
		GasUsed:           r.GasUsed,
		CumulativeGasUsed: r.CumulativeGasUsed,
		EffectiveGasPrice: tx.EffectiveGasPrice.String(),
		Logs:              []logEntry{},
		Bloom:             hexutil.Encode(r.Bloom[:]),
	}
	if r.ContractAddress != (common.Address{}) {
		addr := strings.ToLower(r.ContractAddress.Hex())
		out.ContractAddress = &addr
	}
	for _, l := range r.Logs {
		entry := logEntry{Address: strings.ToLower(l.Address.Hex()), Topics: []string{}, Data: hexutil.Encode(l.Data)}
		for _, topic := range l.Topics {
			entry.Topics = append(entry.Topics, topic.Hex())
		}
		out.Logs = append(out.Logs, entry)
	}
	return out
}

// firstBlockCase is a chain's first block with no autobahn.json, which sets up
// only the protocol accounts.
func firstBlockCase() tcase {
	return tcase{Name: "first block without evm_alloc", Input: input{
		ChainID: chainID,
		Fork:    "sei-amsterdam",
		Context: blockCtx{
			Number:     1,
			Timestamp:  1_700_000_000,
			GasLimit:   30_000_000,
			Coinbase:   "0x00000000000000000000000000000000000000fe",
			BaseFee:    common.Hash{}.Hex(),
			Prevrandao: common.Hash{}.Hex(),
			ParentHash: common.Hash{}.Hex(),
		},
		PreState: []account{},
		Txs:      []string{},
	}}
}
