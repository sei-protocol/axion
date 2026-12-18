package sender

import (
	"crypto/mldsa"
	"fmt"
	"math"
	"math/big"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/sei-protocol/sei-load/config"
	"github.com/sei-protocol/sei-load/types"
)

const (
	pqAuthType     = 0x70
	mldsa65ID      = 8
	keccakID       = 1
	signatureBytes = 3309
	verifyGas      = 80_000
	bindingGas     = 2_100
	authByteGas    = 16
)

type pqSigner struct {
	keys sync.Map
}

// CheckPQConfig restricts runs to the sender layout the PQ genesis provisions.
func CheckPQConfig(cfg *config.LoadConfig) error {
	pool := cfg.Accounts
	if cfg.Funding != nil || cfg.Settings.Prewarm || pool == nil || pool.Seed == "" ||
		pool.Accounts <= 0 || pool.Accounts%2 != 0 || pool.Disjoint || pool.NewAccountRate != 0 {
		return fmt.Errorf("PQ load requires a prefunded, seeded, even-sized shared account pool without prewarm")
	}
	if cfg.ShardRouting == nil {
		return fmt.Errorf("PQ load requires owner-validator shard routing")
	}
	if len(cfg.Scenarios) != 1 || cfg.Scenarios[0].Accounts != nil {
		return fmt.Errorf("PQ load requires one scenario using the shared account pool")
	}
	scenario := cfg.Scenarios[0]
	switch strings.ToLower(scenario.Name) {
	case "evmtransfer":
	case "clob":
		if scenario.ContractAddress == "" {
			return fmt.Errorf("PQ CLOB load requires the deployed sei-load CLOBv1 contract address")
		}
	default:
		return fmt.Errorf("unsupported PQ load scenario %q", scenario.Name)
	}
	return nil
}

func (s *pqSigner) key(account types.Account) (*mldsa.PrivateKey, error) {
	if key, ok := s.keys.Load(account.Address); ok {
		return key.(*mldsa.PrivateKey), nil
	}
	if !account.Tracked || account.PrivKey == nil {
		return nil, fmt.Errorf("PQ load requires a tracked, prefunded sender: %s", account.Address)
	}
	var seed [32]byte
	account.PrivKey.D.FillBytes(seed[:])
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		return nil, err
	}
	s.keys.Store(account.Address, key)
	return key, nil
}

type pqBody struct {
	ChainID            *big.Int
	Nonce              uint64
	Tip                *big.Int
	Fee                *big.Int
	Gas                uint64
	To                 *common.Address `rlp:"nil"`
	Value              *big.Int
	Data               []byte
	AccessList         ethtypes.AccessList
	AuthorizationList  []struct{}
	Sender             common.Address
	Algorithm          uint8
	Hash               uint8
	ClassicalSignature []byte `rlp:"optional"`
	PQSignature        []byte `rlp:"optional"`
}

func pqWire(v pqBody) ([]byte, error) {
	raw, err := rlp.EncodeToBytes(v)
	if err != nil {
		return nil, err
	}
	return append([]byte{pqAuthType}, raw...), nil
}

func (s *pqSigner) sign(tx *ethtypes.Transaction, chainID *big.Int, account types.Account) ([]byte, error) {
	if tx.Type() != ethtypes.DynamicFeeTxType {
		return nil, fmt.Errorf("PQ adapter expects an EIP-1559 transaction, got type %d", tx.Type())
	}
	key, err := s.key(account)
	if err != nil {
		return nil, err
	}
	// SIP-5 charges the sum of these fields' RLP lengths, not the enclosing list.
	authLen := uint64(rlp.BytesSize(account.Address[:])) + 3 + signatureBytes + 3
	surcharge := verifyGas + bindingGas + authByteGas*authLen
	if tx.Gas() > math.MaxUint64-surcharge {
		return nil, fmt.Errorf("PQ surcharge overflows the gas limit")
	}
	body := pqBody{
		ChainID: chainID, Nonce: tx.Nonce(), Tip: tx.GasTipCap(), Fee: tx.GasFeeCap(),
		Gas: tx.Gas() + surcharge, To: tx.To(), Value: tx.Value(), Data: tx.Data(),
		AccessList: tx.AccessList(), Sender: account.Address, Algorithm: mldsa65ID, Hash: keccakID,
	}
	message, err := pqWire(body)
	if err != nil {
		return nil, err
	}
	signature, err := key.SignDeterministic(crypto.Keccak256(message), &mldsa.Options{Context: "SEI_SIP_5_V1"})
	if err != nil {
		return nil, err
	}
	body.PQSignature = signature
	return pqWire(body)
}
