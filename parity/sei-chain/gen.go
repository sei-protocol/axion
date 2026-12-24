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
	"github.com/holiman/uint256"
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
	return append(cases, wideCases()...)
}

// forkScheduleCases exercises timestamp-gated Osaka (CLZ + EIP-7825 gas cap)
// and Sei Amsterdam (EIP-8024 DUPN) activation across Prague, Osaka, and Sei
// Amsterdam timestamps.
func forkScheduleCases() []tcase {
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("parity/fork-schedule/sender")))
	if err != nil {
		panic(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	clzAddr := common.HexToAddress("0x00000000000000000000000000000000000000f1")
	dupnAddr := common.HexToAddress("0x00000000000000000000000000000000000000f2")
	// PUSH1 1, CLZ (0x1e), PUSH1 0, SSTORE, STOP
	clzCode := hexutil.MustDecode("0x60011e60005500")
	// EIP-8024 DUPN immediate 0x80 duplicates the 17th stack item:
	// PUSH1 0x2a, then 16x PUSH1 0x01, then DUPN 0x80 (0xe6 0x80), PUSH1 0x00, SSTORE, STOP
	dupnCode := make([]byte, 0, 40)
	dupnCode = append(dupnCode, 0x60, 0x2a)
	for range 16 {
		dupnCode = append(dupnCode, 0x60, 0x01)
	}
	dupnCode = append(dupnCode, 0xe6, 0x80, 0x60, 0x00, 0x55, 0x00)

	sign := func(nonce, gas uint64, to common.Address) string {
		raw, err := ethtypes.MustSignNewTx(key, signer, &ethtypes.DynamicFeeTx{
			ChainID:   big.NewInt(chainID),
			Nonce:     nonce,
			GasTipCap: big.NewInt(1),
			GasFeeCap: big.NewInt(10),
			Gas:       gas,
			To:        &to,
		}).MarshalBinary()
		if err != nil {
			panic(err)
		}
		return hexutil.Encode(raw)
	}

	osakaTime := uint64(1000)
	amsterdamTime := uint64(2000)
	timestamps := []struct {
		name string
		ts   uint64
	}{
		{"prague_before_osaka", 999},
		{"osaka_at_activation", 1000},
		{"sei_amsterdam_at_activation", 2000},
	}

	var cases []tcase
	for idx, tc := range timestamps {
		cases = append(cases, tcase{
			Name: "fork_schedule/" + tc.name + "_opcodes",
			Input: input{
				ChainID:          chainID,
				Fork:             "sei-amsterdam",
				OsakaTime:        &osakaTime,
				SeiAmsterdamTime: &amsterdamTime,
				Context: blockCtx{
					Number:     uint64(10 + idx*2),
					Timestamp:  tc.ts,
					GasLimit:   30_000_000,
					Coinbase:   common.HexToAddress("0x00000000000000000000000000000000000000fe").Hex(),
					BaseFee:    common.BigToHash(big.NewInt(1)).Hex(),
					Prevrandao: common.BigToHash(big.NewInt(int64(10 + idx*2))).Hex(),
					ParentHash: common.BigToHash(big.NewInt(int64(9 + idx*2))).Hex(),
				},
				PreState: []account{
					{Address: strings.ToLower(addr.Hex()), Balance: "1000000000000000000", Nonce: 0, Code: "0x"},
					{Address: strings.ToLower(clzAddr.Hex()), Balance: "0", Nonce: 1, Code: hexutil.Encode(clzCode)},
					{Address: strings.ToLower(dupnAddr.Hex()), Balance: "0", Nonce: 1, Code: hexutil.Encode(dupnCode)},
				},
				Txs: []string{
					sign(0, 100_000, clzAddr),
					sign(1, 100_000, dupnAddr),
				},
			},
		})
		cases = append(cases, tcase{
			Name: "fork_schedule/" + tc.name + "_gas_cap",
			Input: input{
				ChainID:          chainID,
				Fork:             "sei-amsterdam",
				OsakaTime:        &osakaTime,
				SeiAmsterdamTime: &amsterdamTime,
				Context: blockCtx{
					Number:     uint64(11 + idx*2),
					Timestamp:  tc.ts,
					GasLimit:   30_000_000,
					Coinbase:   common.HexToAddress("0x00000000000000000000000000000000000000fe").Hex(),
					BaseFee:    common.BigToHash(big.NewInt(1)).Hex(),
					Prevrandao: common.BigToHash(big.NewInt(int64(11 + idx*2))).Hex(),
					ParentHash: common.BigToHash(big.NewInt(int64(10 + idx*2))).Hex(),
				},
				PreState: []account{
					{Address: strings.ToLower(addr.Hex()), Balance: "1000000000000000000", Nonce: 0, Code: "0x"},
				},
				Txs: []string{
					sign(0, 20_000_000, common.HexToAddress("0x00000000000000000000000000000000000000a9")),
				},
			},
		})
	}
	return cases
}

// wideCases returns deterministic blocks with balances, gas*fee products, and
// transaction costs above 2^128 wei. Effective gas prices stay below 2^96 so
// receipt_hash and AppHash are compared alongside post-state and receipts.
func wideCases() []tcase {
	signer := ethtypes.LatestSignerForChainID(big.NewInt(chainID))
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("parity/wide/sender")))
	if err != nil {
		panic(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x00000000000000000000000000000000000000a1")

	pow2 := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	u128Max := new(big.Int).Sub(pow2(128), big.NewInt(1))
	hugeBalance := pow2(200)
	feeCap128 := pow2(128)
	feeCap130 := pow2(130)
	wideCost := new(big.Int).Add(new(big.Int).Mul(big.NewInt(21_000), feeCap128), pow2(129))

	sign := func(tx ethtypes.TxData) string {
		raw, err := ethtypes.MustSignNewTx(key, signer, tx).MarshalBinary()
		if err != nil {
			panic(err)
		}
		return hexutil.Encode(raw)
	}

	mkCase := func(name string, number uint64, baseFee, balance *big.Int, cut bool, txs ...string) tcase {
		return tcase{
			Name: name,
			Input: input{
				ChainID: chainID,
				Fork:    "sei-amsterdam",
				Context: blockCtx{
					Number:     number,
					Timestamp:  1_700_000_000 + number,
					GasLimit:   30_000_000,
					Coinbase:   "0x00000000000000000000000000000000000000cc",
					BaseFee:    common.BigToHash(baseFee).Hex(),
					Prevrandao: common.BigToHash(big.NewInt(int64(number))).Hex(),
					ParentHash: common.BigToHash(big.NewInt(int64(number - 1))).Hex(),
				},
				PreState: []account{{
					Address: strings.ToLower(addr.Hex()),
					Balance: balance.String(),
					Nonce:   0,
					Code:    "0x",
				}},
				Txs: txs,
				Cut: cut,
			},
		}
	}

	authKey, err := crypto.ToECDSA(crypto.Keccak256([]byte("parity/wide/authority")))
	if err != nil {
		panic(err)
	}
	auth, err := ethtypes.SignSetCode(authKey, ethtypes.SetCodeAuthorization{
		ChainID: *uint256.NewInt(chainID),
		Address: recipient,
		Nonce:   0,
	})
	if err != nil {
		panic(err)
	}
	legacyCost := new(big.Int).Add(new(big.Int).Mul(big.NewInt(21_000), feeCap128), big.NewInt(1))
	alCost := new(big.Int).Add(new(big.Int).Mul(big.NewInt(26_000), feeCap128), big.NewInt(1))

	return []tcase{
		// gas_limit * u128::MAX > 2^128 with balance > 2^128: Revm and Evm2 must agree with sei-chain.
		mkCase("wide/gas_times_u128_max", 2, big.NewInt(10), hugeBalance, false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(1), GasFeeCap: u128Max,
				Gas: 21_000, To: &recipient, Value: big.NewInt(7),
			}),
		),
		// fee_cap = 2^128, tip = 100, base_fee = 10, balance > 2^128: executes with effective_gas_price = 110.
		mkCase("wide/fee_cap_above_128", 3, big.NewInt(10), hugeBalance, false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(100), GasFeeCap: feeCap128,
				Gas: 21_000, To: &recipient, Value: pow2(129),
			}),
		),
		// Exact 256-bit cost boundary: balance == gas * 2^128 + 2^129 executes; balance - 1 is rejected.
		mkCase("wide/cost_exact_balance", 4, big.NewInt(10), wideCost, false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(1), GasFeeCap: feeCap128,
				Gas: 21_000, To: &recipient, Value: pow2(129),
			}),
		),
		mkCase("wide/cost_one_wei_short", 5, big.NewInt(10), new(big.Int).Sub(wideCost, big.NewInt(1)), false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(1), GasFeeCap: feeCap128,
				Gas: 21_000, To: &recipient, Value: pow2(129),
			}),
		),
		// Wide base_fee = 2^95 (> u64::MAX), fee_cap = 2^128, tip = 2^95 - 1 -> effective_gas_price = 2^96 - 1.
		mkCase("wide/base_fee_and_fee_cap", 6, pow2(95), hugeBalance, false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: new(big.Int).Sub(pow2(95), big.NewInt(1)), GasFeeCap: feeCap128,
				Gas: 21_000, To: &recipient, Value: big.NewInt(1),
			}),
		),
		// Cut nonce conflict: wide-fee tx outbids narrow-fee tx and executes when funded above 2^128.
		mkCase("wide/cut_nonce_conflict_funded", 7, big.NewInt(10), hugeBalance, true,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(5), GasFeeCap: big.NewInt(100),
				Gas: 21_000, To: &recipient, Value: big.NewInt(1),
			}),
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: big.NewInt(50), GasFeeCap: feeCap130,
				Gas: 21_000, To: &recipient, Value: big.NewInt(2),
			}),
		),
		// tip_cap > fee_cap when both exceed 2^128 is rejected.
		mkCase("wide/tip_above_fee_cap", 8, big.NewInt(10), hugeBalance, false,
			sign(&ethtypes.DynamicFeeTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasTipCap: feeCap130, GasFeeCap: feeCap128,
				Gas: 21_000, To: &recipient, Value: big.NewInt(1),
			}),
		),
		// Wide EIP-7702 (type 4): fee_cap = 2^128, tip = 100, valid authorization delegates authority -> recipient.
		mkCase("wide/eip7702_fee_cap_above_128", 9, big.NewInt(10), hugeBalance, false,
			sign(&ethtypes.SetCodeTx{
				ChainID:    uint256.NewInt(chainID),
				Nonce:      0,
				GasTipCap:  uint256.NewInt(100),
				GasFeeCap:  uint256.MustFromBig(feeCap128),
				Gas:        60_000,
				To:         recipient,
				Value:      uint256.NewInt(1),
				AccessList: ethtypes.AccessList{{Address: recipient, StorageKeys: []common.Hash{common.HexToHash("0x01")}}},
				AuthList:   []ethtypes.SetCodeAuthorization{auth},
			}),
		),
		// Wide legacy (type 0): gas_price = 2^128, 1 wei short of upfront cost is rejected.
		mkCase("wide/legacy_cost_one_wei_short", 10, big.NewInt(10), new(big.Int).Sub(legacyCost, big.NewInt(1)), false,
			sign(&ethtypes.LegacyTx{
				Nonce: 0, GasPrice: feeCap128, Gas: 21_000, To: &recipient, Value: big.NewInt(1),
			}),
		),
		// Wide EIP-2930 (type 1): gas_price = 2^128 with access list, 1 wei short of upfront cost is rejected.
		mkCase("wide/eip2930_cost_one_wei_short", 11, big.NewInt(10), new(big.Int).Sub(alCost, big.NewInt(1)), false,
			sign(&ethtypes.AccessListTx{
				ChainID: big.NewInt(chainID), Nonce: 0, GasPrice: feeCap128, Gas: 26_000,
				To: &recipient, Value: big.NewInt(1),
				AccessList: ethtypes.AccessList{{Address: recipient, StorageKeys: []common.Hash{common.HexToHash("0x01")}}},
			}),
		),
	}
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
