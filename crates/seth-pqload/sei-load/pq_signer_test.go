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
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/sei-protocol/sei-load/config"
	"github.com/sei-protocol/sei-load/generator"
	"github.com/sei-protocol/sei-load/stats"
	"github.com/sei-protocol/sei-load/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestPQSignerChainIDMatchesGeth(t *testing.T) {
	chainID := big.NewInt(713799)
	account := types.NewAccount(true)
	for _, id := range []int64{0, 713799, 713800} {
		t.Run(fmt.Sprint(id), func(t *testing.T) {
			tx := ethtypes.NewTx(&ethtypes.DynamicFeeTx{ChainID: big.NewInt(id)})
			classical, err := ethtypes.SignTx(tx, ethtypes.LatestSignerForChainID(chainID), account.PrivKey)
			raw, pqErr := new(pqSigner).sign(tx, chainID, account)
			if id == 713800 {
				require.ErrorIs(t, err, ethtypes.ErrInvalidChainId)
				require.ErrorIs(t, pqErr, ethtypes.ErrInvalidChainId)
				require.Empty(t, raw)
				return
			}
			require.NoError(t, err)
			require.NoError(t, pqErr)
			var body pqBody
			require.NoError(t, rlp.DecodeBytes(raw[1:], &body))
			require.Zero(t, classical.ChainId().Cmp(body.ChainID))
		})
	}
}

type pqTestRPC struct {
	wire  chan common.Hash
	heads chan *ethtypes.Header
	hash  atomic.Pointer[common.Hash]
}

func (p *pqTestRPC) SendRawTransaction(raw hexutil.Bytes) (common.Hash, error) {
	if len(raw) == 0 || raw[0] != pqAuthType {
		return common.Hash{}, fmt.Errorf("expected PQ wire bytes")
	}
	hash := crypto.Keccak256Hash(raw)
	p.wire <- hash
	return hash, nil
}

func (p *pqTestRPC) GetBlockReceipts(block string) []map[string]any {
	if block != "0x2" {
		return []map[string]any{}
	}
	return []map[string]any{{"transactionHash": p.hash.Load(), "status": "0x1"}}
}

func (p *pqTestRPC) NewHeads(ctx context.Context) (*rpc.Subscription, error) {
	notifier, ok := rpc.NotifierFromContext(ctx)
	if !ok {
		return nil, rpc.ErrNotificationsUnsupported
	}
	sub := notifier.CreateSubscription()
	go func() {
		for {
			select {
			case head := <-p.heads:
				_ = notifier.Notify(sub.ID, head)
			case <-sub.Err():
				return
			}
		}
	}()
	return sub, nil
}

func TestPQSenderTracksWireHash(t *testing.T) {
	t.Setenv("SETH_PQLOAD_MLDSA65", "1")
	for _, tc := range []struct {
		name string
		size int
	}{{"single", 1}, {"batched", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			api := &pqTestRPC{wire: make(chan common.Hash, 1), heads: make(chan *ethtypes.Header, 2)}
			server := rpc.NewServer()
			defer server.Stop()
			require.NoError(t, server.RegisterName("eth", api))
			ws := server.WebsocketHandler([]string{"*"})
			endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Upgrade") == "websocket" {
					ws.ServeHTTP(w, r)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if bytes.Contains(body, []byte(`"eth_sendRawTransaction"`)) &&
					bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) != (tc.size > 1) {
					http.Error(w, "unexpected JSON-RPC submission mode", http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				server.ServeHTTP(w, r)
			}))
			defer endpoint.Close()
			settings := config.DefaultSettings()
			settings.SendBatchSize = tc.size
			cfg := &config.LoadConfig{ChainID: 713799, SeiChainID: "test-chain", Endpoints: []string{endpoint.URL}, Settings: &settings}
			collector := stats.NewCollector()
			tracker := stats.NewOutcomeTracker(cfg.SeiChainID, time.Minute, 8, 1, collector)
			sender := NewShardedSender(cfg, rate.NewLimiter(rate.Inf, 1), collector, tracker)
			run := make(chan error, 2)
			go func() { run <- tracker.Run(ctx, endpoint.URL) }()
			go func() { run <- sender.Run(ctx) }()
			defer func() {
				cancel()
				for range 2 {
					require.ErrorIs(t, <-run, context.Canceled)
				}
			}()
			tx := unsignedLoadTx(types.NewAccount(true), 0)
			tx.Scenario.Operation = "transfer"
			require.NoError(t, sender.Send(ctx, tx))
			require.NoError(t, sender.Flush(ctx))
			select {
			case hash := <-api.wire:
				api.hash.Store(&hash)
			case <-ctx.Done():
				t.Fatal("no PQ envelope reached RPC")
			}
			require.Eventually(t, func() bool { return tracker.Summary().InflightAtShutdown == 1 }, time.Second, time.Millisecond)
			for _, n := range []int64{1, 2} {
				api.heads <- &ethtypes.Header{Number: big.NewInt(n), Difficulty: big.NewInt(0)}
			}
			require.Eventually(t, func() bool { return tracker.Summary().Included == 1 }, time.Second, time.Millisecond)
		})
	}
}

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
	accounts, err := types.DeriveAccounts("parity-test", 1, 2, true)
	require.NoError(t, err)
	require.Equal(t, "0x610D5415c13a2d864fDeF60552cEaB7B4feb6980", accounts[0].Address.Hex())
	require.Equal(t, "0x366Aa042911440686A87BA1aE5DD07c60Ef1bc92", accounts[1].Address.Hex())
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
