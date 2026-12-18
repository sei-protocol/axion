package sender

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"testing"
	"testing/synctest"

	"github.com/ethereum/go-ethereum/common"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/sei-protocol/sei-load/config"
	"github.com/sei-protocol/sei-load/generator"
	"github.com/sei-protocol/sei-load/types"
)

var doneComparing = errors.New("finished comparing bodies")

type compareBodies struct {
	t      *testing.T
	pq     pqSigner
	left   int
	sent   int
	ops    map[string]int
	vector io.Writer
}

func (*compareBodies) Flush(context.Context) error { return nil }
func (*compareBodies) Nonce(types.Account) uint64  { return 17 }

func (c *compareBodies) Send(_ context.Context, tx *types.LoadTx) error {
	c.t.Helper()
	chainID := big.NewInt(713799)
	account := tx.Scenario.Sender
	signer := ethtypes.LatestSignerForChainID(chainID)
	classical, err := ethtypes.SignTx(tx.EthTx, signer, account.PrivKey)
	if err != nil {
		c.t.Fatal(err)
	}
	raw, err := c.pq.sign(tx.EthTx, chainID, account)
	if err != nil {
		c.t.Fatal(err)
	}
	if raw[0] != 0x70 {
		c.t.Fatal("expected SIP-5 envelope")
	}
	var onWire pqBody
	if err := rlp.DecodeBytes(raw[1:], &onWire); err != nil {
		c.t.Fatal(err)
	}
	from, err := ethtypes.Sender(signer, classical)
	if err != nil || onWire.Sender != from || len(onWire.ClassicalSignature) != 0 || len(onWire.AuthorizationList) != 0 {
		c.t.Fatal("sender or authorization mismatch")
	}
	if onWire.Gas != classical.Gas()+135476 {
		c.t.Fatalf("wrong ML-DSA-65 surcharge: %d", onWire.Gas-classical.Gas())
	}
	normalized := ethtypes.NewTx(&ethtypes.DynamicFeeTx{
		ChainID: onWire.ChainID, Nonce: onWire.Nonce, Gas: onWire.Gas - 135476,
		GasTipCap: onWire.Tip, GasFeeCap: onWire.Fee, To: onWire.To,
		Value: onWire.Value, Data: onWire.Data, AccessList: onWire.AccessList,
	})
	want, _ := classical.WithSignature(signer, make([]byte, 65))
	var gotBytes, wantBytes []byte
	gotBytes, err = normalized.MarshalBinary()
	if err != nil {
		c.t.Fatal(err)
	}
	wantBytes, err = want.MarshalBinary()
	if err != nil || !bytes.Equal(gotBytes, wantBytes) {
		c.t.Fatalf("unsigned body differs: got %x, want %x (%v)", gotBytes, wantBytes, err)
	}
	signature := onWire.PQSignature
	onWire.ClassicalSignature = nil
	onWire.PQSignature = nil
	msg, err := pqWire(onWire)
	if err != nil {
		c.t.Fatal(err)
	}
	key, err := c.pq.key(account)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := mldsa.Verify(key.Public().(*mldsa.PublicKey), crypto.Keccak256(msg),
		signature, &mldsa.Options{Context: "SEI_SIP_5_V1"}); err != nil {
		c.t.Fatal(err)
	}
	if c.vector != nil && (c.sent < 64 || c.ops[tx.Scenario.Operation] == 0) {
		// The pinned MockDeploy assigns a random address to each contract.
		// After checking the actual body, freeze that address in the fixture.
		if len(normalized.Data()) != 0 {
			to := common.HexToAddress("0x000000000000000000000000000000000000c10b")
			normalized = ethtypes.NewTx(&ethtypes.DynamicFeeTx{
				ChainID: onWire.ChainID, Nonce: onWire.Nonce, Gas: onWire.Gas - 135476,
				GasTipCap: onWire.Tip, GasFeeCap: onWire.Fee, To: &to,
				Value: onWire.Value, Data: onWire.Data, AccessList: onWire.AccessList,
			})
		}
		goldenClassical, err := ethtypes.SignTx(normalized, signer, account.PrivKey)
		if err != nil {
			c.t.Fatal(err)
		}
		goldenPQ, err := c.pq.sign(normalized, chainID, account)
		if err != nil {
			c.t.Fatal(err)
		}
		classicalRaw, err := goldenClassical.MarshalBinary()
		if err != nil {
			c.t.Fatal(err)
		}
		if _, err := fmt.Fprintln(c.vector, hex.EncodeToString(classicalRaw), hex.EncodeToString(goldenPQ)); err != nil {
			c.t.Fatal(err)
		}
	}
	tx.SignedRaw = raw
	if tx.Hash() != crypto.Keccak256Hash(raw) {
		c.t.Fatal("receipt tracker must use the transmitted envelope hash")
	}
	c.ops[tx.Scenario.Operation]++
	c.sent++
	c.left--
	if c.left == 0 {
		return doneComparing
	}
	return nil
}

func TestPQSignsPinnedGeneratorBodies(t *testing.T) {
	var vectors *os.File
	if path := os.Getenv("PQLOAD_TEST_VECTORS"); path != "" {
		var err error
		vectors, err = os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer vectors.Close()
	}
	for _, tc := range []struct {
		name, scenario string
		n, ops         int
	}{
		{"transfer", `{"name":"EVMTransfer","weight":1}`, 64, 1},
		{"clob", `{"name":"CLOB","weight":1,"keyDistribution":{"Name":"uniform"},"recordCount":1271,
			"operations":{"clob_rest":2651,"clob_post_only_reject":1859,"clob_take":36,"clob_cancel":2651,"clob_cancel_missing":2802}}`, 2048, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, err := config.ParseLoadConfig([]byte(`{"chainId":713799,"seed":42,
				"accounts":{"seed":"parity-test","count":8},"scenarios":[` + tc.scenario + `]}`))
				if err != nil {
					t.Fatal(err)
				}
				settings := config.DefaultSettings()
				cfg.Settings = &settings
				cfg.MockDeploy = true
				rng := generator.ResolveSeed(cfg)
				gen, err := generator.NewGenerator(t.Context(), rng, cfg, types.Account{})
				if err != nil {
					t.Fatal(err)
				}
				comparison := &compareBodies{t: t, left: tc.n, ops: map[string]int{}}
				if vectors != nil {
					comparison.vector = vectors
				}
				if err := gen.Run(t.Context(), rng, comparison); !errors.Is(err, doneComparing) {
					t.Fatal(err)
				}
				if len(comparison.ops) != tc.ops {
					t.Fatalf("unexpected operation coverage: %v", comparison.ops)
				}
			})
		})
	}
}
