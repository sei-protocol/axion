package main

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"math/rand"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const chainID = 713715

// contractCode stores its first calldata word in slot 0, logs it, and reverts when
// it is 1.
var (
	contractCode = hexutil.MustDecode("0x60003580600055600052" +
		"7f" + strings.Repeat("ab", 32) + "60206000a1" +
		"600035600114603a57005b60008080fd")
	initCode = append(hexutil.MustDecode(fmt.Sprintf("0x60%02x80600b6000396000f3", len(contractCode))), contractCode...)
	deployed = common.HexToAddress("0x00000000000000000000000000000000000000c0")
)

type sender struct {
	key     *ecdsa.PrivateKey
	addr    common.Address
	nonce   uint64
	balance *big.Int
}

// generate returns count random blocks of transfers, contract creations and
// calls, storage writes, reverts, logs, transactions the executor must reject
// for their nonce, balance, gas or fee cap, and transactions the block must
// drop. Half of the blocks are cuts, whose transactions are in no order.
func generate(seed int64, count int) []tcase {
	r := rand.New(rand.NewSource(seed))
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	cases := make([]tcase, count)
	for i := range cases {
		baseFee := []int64{0, 1, 7, 1_000_000_000}[r.Intn(4)]
		gasLimit := []uint64{30_000_000, 100_000}[r.Intn(2)]
		in := input{
			ChainID: chainID,
			Fork:    "sei-amsterdam",
			Context: blockCtx{
				Number:     1 + uint64(r.Intn(1000)),
				Timestamp:  1_700_000_000 + uint64(r.Intn(1000)),
				GasLimit:   gasLimit,
				Coinbase:   hexutil.Encode(randBytes(r, 20)),
				BaseFee:    common.BigToHash(big.NewInt(baseFee)).Hex(),
				Prevrandao: hexutil.Encode(randBytes(r, 32)),
				ParentHash: hexutil.Encode(randBytes(r, 32)),
			},
			PreState: []account{{Address: strings.ToLower(deployed.Hex()), Balance: "0", Code: hexutil.Encode(contractCode),
				Storage: []slot{{Slot: common.Hash{}.Hex(), Value: common.BigToHash(big.NewInt(9)).Hex()}}}},
			Txs: []string{},
		}
		senders := make([]*sender, 1+r.Intn(4))
		for j := range senders {
			key, err := crypto.ToECDSA(crypto.Keccak256([]byte(fmt.Sprintf("parity/%d/%d/%d", seed, i, j))))
			if err != nil {
				panic(err)
			}
			balance := []int64{1_000_000_000_000_000_000, 1_000_000_000_000_000, 100_000}[r.Intn(3)]
			s := &sender{key: key, addr: crypto.PubkeyToAddress(key.PublicKey), nonce: uint64(r.Intn(3)), balance: big.NewInt(balance)}
			senders[j] = s
			in.PreState = append(in.PreState, account{Address: strings.ToLower(s.addr.Hex()), Balance: s.balance.String(), Nonce: s.nonce, Code: "0x"})
		}
		room := gasLimit
		for range r.Intn(9) {
			s := senders[r.Intn(len(senders))]
			tx := randomTx(r, s, baseFee, gasLimit, &room)
			if tx == nil {
				continue
			}
			raw, err := ethtypes.MustSignNewTx(s.key, signer, tx).MarshalBinary()
			if err != nil {
				panic(err)
			}
			in.Txs = append(in.Txs, hexutil.Encode(raw))
			if dropsInvalidTxs && r.Intn(4) == 0 {
				in.Txs = append(in.Txs, hexutil.Encode(oddTx(r, s, raw)))
			}
		}
		if in.Cut = r.Intn(2) == 0; in.Cut {
			r.Shuffle(len(in.Txs), func(i, j int) { in.Txs[i], in.Txs[j] = in.Txs[j], in.Txs[i] })
		}
		cases[i] = tcase{Name: fmt.Sprintf("generated/%d/%d", seed, i), Input: in}
	}
	return cases
}

// randomTx returns nil instead of a transaction meant to apply that might not
// fit in the block gas left or the sender's balance, since a rejection would
// leave the sender's later nonces unused.
func randomTx(r *rand.Rand, s *sender, baseFee int64, gasLimit uint64, room *uint64) ethtypes.TxData {
	nonce, gas, value := s.nonce, uint64(100_000), big.NewInt(int64(r.Intn(1000)))
	to, data := &deployed, common.BigToHash(big.NewInt(int64(r.Intn(3)))).Bytes()
	tip := big.NewInt(int64(r.Intn(3)))
	feeCap := new(big.Int).Add(big.NewInt(baseFee), big.NewInt(int64(r.Intn(3))))
	valid := true
	switch r.Intn(16) {
	case 0, 1:
		to, data, gas = &common.Address{0xee, byte(r.Intn(256))}, nil, 30_000
	case 2:
		to, data, gas = nil, initCode, 200_000
	case 3:
		nonce, valid = nonce+1+uint64(r.Intn(3)), false
	case 4:
		value, valid = new(big.Int).Lsh(big.NewInt(1), 80), false
	case 5:
		gas, valid = gasLimit+1, false
	case 6:
		if baseFee > 0 {
			feeCap, valid = big.NewInt(baseFee-1), false
		}
	case 7:
		to, gas, valid = nil, 21_000, false
	}
	if valid {
		cost := new(big.Int).Add(new(big.Int).Mul(new(big.Int).SetUint64(gas), feeCap), value)
		if gas > *room || cost.Cmp(s.balance) > 0 {
			return nil
		}
		*room -= gas
		s.balance.Sub(s.balance, cost)
		s.nonce++
	}
	if tip.Cmp(feeCap) > 0 {
		tip.Set(feeCap)
	}
	switch r.Intn(3) {
	case 0:
		return &ethtypes.LegacyTx{Nonce: nonce, GasPrice: feeCap, Gas: gas, To: to, Value: value, Data: data}
	case 1:
		return &ethtypes.AccessListTx{ChainID: big.NewInt(chainID), Nonce: nonce, GasPrice: feeCap, Gas: gas, To: to, Value: value, Data: data,
			AccessList: ethtypes.AccessList{{Address: deployed, StorageKeys: []common.Hash{{}}}}}
	default:
		return &ethtypes.DynamicFeeTx{ChainID: big.NewInt(chainID), Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: gas, To: to, Value: value, Data: data}
	}
}

// oddTx returns bytes that a block must drop, or a transaction of s whose fees
// need more than 128 bits, which can win a nonce but which s cannot pay for. raw
// is a valid transaction to break.
func oddTx(r *rand.Rand, s *sender, raw []byte) []byte {
	chain, wide := big.NewInt(chainID), new(big.Int).Lsh(big.NewInt(1+int64(r.Intn(3))), uint(120+r.Intn(121)))
	nonce := s.nonce - min(s.nonce, uint64(r.Intn(2)))
	fee := ethtypes.DynamicFeeTx{ChainID: chain, Nonce: nonce, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(2_000_000_000), Gas: 21_000, To: &deployed, Value: new(big.Int)}
	var tx ethtypes.TxData = &fee
	switch r.Intn(12) {
	case 0:
		return randBytes(r, r.Intn(200))
	case 1:
		return raw[:r.Intn(len(raw))]
	case 2:
		return append(slices.Clone(raw), byte(r.Intn(256)))
	case 3, 4:
		// The signature may recover another sender, fail, or be out of range.
		broken := slices.Clone(raw)
		broken[r.Intn(len(broken))] ^= byte(1 << r.Intn(8))
		return broken
	case 5:
		fee.ChainID = big.NewInt(chainID + 1)
	case 6:
		broken, err := ethtypes.MustSignNewTx(s.key, ethtypes.HomesteadSigner{}, &ethtypes.LegacyTx{Nonce: nonce, GasPrice: fee.GasFeeCap, Gas: 21_000, To: &deployed}).MarshalBinary()
		if err != nil {
			panic(err)
		}
		return broken
	case 7:
		// The cost is above 256 bits.
		fee.Value = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	case 8:
		fee.GasTipCap = wide
	case 9:
		fee.GasFeeCap, fee.GasTipCap = wide, new(big.Int).Rsh(wide, uint(r.Intn(3)))
	case 10:
		tx = &ethtypes.LegacyTx{Nonce: nonce, GasPrice: wide, Gas: 21_000, To: &deployed}
	default:
		tx = &ethtypes.AccessListTx{ChainID: chain, Nonce: nonce, GasPrice: wide, Gas: 21_000, To: &deployed}
	}
	odd, err := ethtypes.MustSignNewTx(s.key, ethtypes.LatestSignerForChainID(fee.ChainID), tx).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return odd
}

func randBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	r.Read(b)
	return b
}
