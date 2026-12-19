package sender

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"fmt"
	"log"
	"math"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/sei-protocol/sei-load/config"
	"github.com/sei-protocol/sei-load/generator/offline"
	"github.com/sei-protocol/sei-load/types"
)

const (
	pqAuthType  = 0x70
	mldsa44ID   = 1
	mldsa65ID   = 8
	keccakID    = 1
	bindingGas  = 2_100
	authByteGas = 16
)

type pqSigner struct {
	use44 bool
}

func pqSignerFromEnv() *pqSigner {
	switch os.Getenv("SETH_PQLOAD_AUTH") {
	case "mldsa44":
		return &pqSigner{use44: true}
	case "mldsa65":
		return new(pqSigner)
	case "":
		if os.Getenv("SETH_PQLOAD_MLDSA65") == "1" {
			return new(pqSigner)
		}
	}
	return nil
}

func (s *pqSigner) parameters() (id uint8, signatureBytes, verifyGas uint64) {
	if s.use44 {
		return mldsa44ID, 2420, 40_000
	}
	return mldsa65ID, 3309, 80_000
}

// CheckPQConfig restricts runs to the sender layout the PQ genesis provisions.
func CheckPQConfig(ctx context.Context, cfg *config.LoadConfig) error {
	signer := pqSignerFromEnv()
	if signer == nil {
		if value := os.Getenv("SETH_PQLOAD_AUTH"); value != "" {
			return fmt.Errorf("unsupported PQ authorization %q", value)
		}
		signer = new(pqSigner)
	}
	batch, err := pqBatchSize()
	if err != nil {
		return err
	}
	if batch > 1 {
		log.Printf("chapter 05 batching (0x74): up to %d consecutive transactions per sender", batch)
	}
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
	var contract common.Address
	var runtimeCode []byte
	switch strings.ToLower(scenario.Name) {
	case "evmtransfer":
	case "clob":
		if !common.IsHexAddress(scenario.ContractAddress) {
			return fmt.Errorf("PQ CLOB load requires the deployed sei-load CLOBv1 contract address")
		}
		contract = common.HexToAddress(scenario.ContractAddress)
	default:
		return fmt.Errorf("unsupported PQ load scenario %q", scenario.Name)
	}
	if cfg.Settings.DryRun {
		return nil
	}
	if strings.EqualFold(scenario.Name, "clob") {
		var err error
		runtimeCode, err = offline.CLOBRuntimeCode()
		if err != nil {
			return err
		}
	}
	committee, err := config.NewCommittee(cfg.ShardRouting)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := signer.checkPQSender(ctx, cfg, committee, 1, contract, runtimeCode); err != nil {
		return err
	}
	if last := pool.Accounts - 1; last > 1 {
		return signer.checkPQSender(ctx, cfg, committee, last, contract, runtimeCode)
	}
	return nil
}

func (s *pqSigner) checkPQSender(ctx context.Context, cfg *config.LoadConfig, committee *config.Committee, index int, contract common.Address, runtimeCode []byte) error {
	shard := cfg.Settings.AccountShard
	sender, err := types.DeriveAccount(cfg.Accounts.Seed, shard, index, true)
	if err != nil {
		return err
	}
	key, err := s.key(sender)
	if err != nil {
		return err
	}
	client, err := rpc.DialContext(ctx, committee.OwnerEndpoint(sender.Address))
	if err != nil {
		return fmt.Errorf("dial PQ binding endpoint for shard %d: %w", shard, err)
	}
	defer client.Close()
	var binding *struct {
		Algorithm hexutil.Uint64 `json:"algId"`
		KeyHash   common.Hash    `json:"pkHash"`
	}
	if err := client.CallContext(ctx, &binding, "sei_getPQBinding", sender.Address, "latest"); err != nil {
		return fmt.Errorf("read PQ binding for shard %d sender %s: %w", shard, sender.Address, err)
	}
	id, _, _ := s.parameters()
	if binding == nil || binding.Algorithm != hexutil.Uint64(id) {
		name := "ML-DSA-65"
		if s.use44 {
			name = "ML-DSA-44"
		}
		return fmt.Errorf("shard %d sender %d (%s) has no %s binding", shard, index, sender.Address, name)
	}
	if binding.KeyHash != crypto.Keccak256Hash(key.PublicKey().Bytes()) {
		return fmt.Errorf("shard %d sender %d (%s) PQ key hash does not match", shard, index, sender.Address)
	}
	if runtimeCode != nil {
		var code hexutil.Bytes
		if err := client.CallContext(ctx, &code, "eth_getCode", contract, "latest"); err != nil {
			return fmt.Errorf("read CLOBv1 code at %s for shard %d sender %d: %w", contract, shard, index, err)
		}
		if !bytes.Equal(code, runtimeCode) {
			return fmt.Errorf("CLOBv1 bytecode at %s does not match pinned sei-load for shard %d sender %d", contract, shard, index)
		}
	}
	return nil
}

func (s *pqSigner) key(account types.Account) (*mldsa.PrivateKey, error) {
	if !account.Tracked || account.PrivKey == nil {
		return nil, fmt.Errorf("PQ load requires a tracked, prefunded sender: %s", account.Address)
	}
	var seed [32]byte
	account.PrivKey.D.FillBytes(seed[:])
	if s.use44 {
		return mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:])
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
}

type pqBody struct {
	ChainID           *big.Int
	Nonce             uint64
	Tip               *big.Int
	Fee               *big.Int
	Gas               uint64
	To                *common.Address `rlp:"nil"`
	Value             *big.Int
	Data              []byte
	AccessList        ethtypes.AccessList
	AuthorizationList []struct{}
	Sender            common.Address
	Algorithm         uint8
	Hash              uint8
	PQSignature       []byte `rlp:"optional"`
}

func pqWire(v pqBody) ([]byte, error) {
	raw, err := rlp.EncodeToBytes(v)
	if err != nil {
		return nil, err
	}
	return append([]byte{pqAuthType}, raw...), nil
}

func (s *pqSigner) sign(tx *ethtypes.Transaction, chainID *big.Int, account types.Account) ([]byte, error) {
	id, signatureBytes, verifyGas := s.parameters()
	// The charge sums the RLP lengths of the authorization fields.
	authLen := uint64(rlp.BytesSize(account.Address[:])) + 2 + signatureBytes + 3
	surcharge := verifyGas + bindingGas + authByteGas*authLen
	body, err := pqTransactionBody(tx, chainID, account.Address, id, surcharge)
	if err != nil {
		return nil, err
	}
	key, err := s.key(account)
	if err != nil {
		return nil, err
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

func pqTransactionBody(tx *ethtypes.Transaction, chainID *big.Int, sender common.Address, id uint8, surcharge uint64) (pqBody, error) {
	if tx.Type() != ethtypes.DynamicFeeTxType {
		return pqBody{}, fmt.Errorf("PQ adapter expects an EIP-1559 transaction, got type %d", tx.Type())
	}
	if id := tx.ChainId(); id.Sign() != 0 && id.Cmp(chainID) != 0 {
		return pqBody{}, fmt.Errorf("%w: have %d want %d", ethtypes.ErrInvalidChainId, id, chainID)
	}
	if tx.Gas() > math.MaxUint64-surcharge {
		return pqBody{}, fmt.Errorf("PQ surcharge overflows the gas limit")
	}
	return pqBody{
		ChainID: chainID, Nonce: tx.Nonce(), Tip: tx.GasTipCap(), Fee: tx.GasFeeCap(),
		Gas: tx.Gas() + surcharge, To: tx.To(), Value: tx.Value(), Data: tx.Data(),
		AccessList: tx.AccessList(), Sender: sender, Algorithm: id, Hash: keccakID,
	}, nil
}
