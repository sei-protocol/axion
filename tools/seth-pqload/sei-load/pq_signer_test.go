package sender

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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
	"github.com/sei-protocol/sei-load/generator/offline"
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

type pqBindingRPC struct {
	bindings map[common.Address]map[string]any
}

type pqCodeRPC struct {
	contract common.Address
	code     hexutil.Bytes
}

func (p *pqCodeRPC) GetCode(address common.Address, block string) (hexutil.Bytes, error) {
	if address != p.contract || block != "latest" {
		return nil, fmt.Errorf("unexpected code query: %s at %s", address, block)
	}
	return p.code, nil
}

func (p *pqBindingRPC) GetPQBinding(address common.Address, block string) (map[string]any, error) {
	binding, ok := p.bindings[address]
	if !ok || block != "latest" {
		return nil, fmt.Errorf("unexpected binding query: %s at %s", address, block)
	}
	return binding, nil
}

func TestPQConfigChecksGenesisBinding(t *testing.T) {
	accounts, err := types.DeriveAccounts("parity-test", 1, 4, true)
	require.NoError(t, err)
	key, err := new(pqSigner).key(accounts[1])
	require.NoError(t, err)
	hash := crypto.Keccak256Hash(key.PublicKey().Bytes())
	lastKey, err := new(pqSigner).key(accounts[3])
	require.NoError(t, err)
	lastHash := crypto.Keccak256Hash(lastKey.PublicKey().Bytes())
	for _, tc := range []struct {
		name        string
		count       int
		binding     map[string]any
		lastBinding map[string]any
		want        string
	}{
		{"matching", 2, map[string]any{"algId": "0x8", "pkHash": hash}, nil, ""},
		{"missing", 2, nil, nil, "has no ML-DSA-65 binding"},
		{"algorithm", 2, map[string]any{"algId": "0x9", "pkHash": hash}, nil, "has no ML-DSA-65 binding"},
		{"key", 2, map[string]any{"algId": "0x8", "pkHash": common.Hash{}}, nil, "PQ key hash does not match"},
		{"matching endpoints", 4, map[string]any{"algId": "0x8", "pkHash": hash}, map[string]any{"algId": "0x8", "pkHash": lastHash}, ""},
		{"oversized pool", 4, map[string]any{"algId": "0x8", "pkHash": hash}, nil, fmt.Sprintf("sender 3 (%s) has no ML-DSA-65 binding", accounts[3].Address)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := rpc.NewServer()
			defer server.Stop()
			require.NoError(t, server.RegisterName("sei", &pqBindingRPC{map[common.Address]map[string]any{
				accounts[1].Address: tc.binding,
				accounts[3].Address: tc.lastBinding,
			}}))
			endpoint := httptest.NewServer(server)
			defer endpoint.Close()
			cfg := &config.LoadConfig{
				Accounts:  &config.AccountConfig{Seed: "parity-test", Accounts: tc.count},
				Settings:  &config.Settings{AccountShard: 1},
				Scenarios: []config.Scenario{{Name: "EVMTransfer"}},
				ShardRouting: &config.ShardRouting{Validators: []config.ShardValidator{{
					ConsensusPubKey: strings.Repeat("01", 32), Power: 1, Endpoint: endpoint.URL,
				}}},
			}
			err := CheckPQConfig(t.Context(), cfg)
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestPQConfigChecksCLOBRuntime(t *testing.T) {
	accounts, err := types.DeriveAccounts("parity-test", 1, 2, true)
	require.NoError(t, err)
	key, err := new(pqSigner).key(accounts[1])
	require.NoError(t, err)
	code, err := offline.CLOBRuntimeCode()
	require.NoError(t, err)
	contract := common.HexToAddress("0xc10b")
	for _, tc := range []struct {
		name string
		code hexutil.Bytes
	}{
		{"matching", code},
		{"missing", nil},
		{"different", []byte{0x60, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := rpc.NewServer()
			defer server.Stop()
			require.NoError(t, server.RegisterName("sei", &pqBindingRPC{map[common.Address]map[string]any{
				accounts[1].Address: {"algId": "0x8", "pkHash": crypto.Keccak256Hash(key.PublicKey().Bytes())},
			}}))
			require.NoError(t, server.RegisterName("eth", &pqCodeRPC{contract: contract, code: tc.code}))
			endpoint := httptest.NewServer(server)
			defer endpoint.Close()
			cfg := &config.LoadConfig{
				Accounts:  &config.AccountConfig{Seed: "parity-test", Accounts: 2},
				Settings:  &config.Settings{AccountShard: 1},
				Endpoints: []string{"http://127.0.0.1:1"},
				Scenarios: []config.Scenario{{Name: "CLOB", ContractAddress: contract.Hex()}},
				ShardRouting: &config.ShardRouting{Validators: []config.ShardValidator{{
					ConsensusPubKey: strings.Repeat("01", 32), Power: 1, Endpoint: endpoint.URL,
				}}},
			}
			err := CheckPQConfig(t.Context(), cfg)
			if tc.name == "matching" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "does not match pinned sei-load")
			}
		})
	}
}

type pqTestRPC struct {
	wire          chan common.Hash
	heads         chan *ethtypes.Header
	hashes        atomic.Pointer[[]common.Hash]
	ambiguous     bool
	admitted      int
	delayReceipts bool
	pendingReads  atomic.Int32
}

type pqNonceMethodUnavailable struct{}

func (pqNonceMethodUnavailable) Error() string  { return "method unavailable" }
func (pqNonceMethodUnavailable) ErrorCode() int { return -32601 }

func (p *pqTestRPC) GetTransactionCount(_ common.Address, block string) (hexutil.Uint64, error) {
	if p.ambiguous {
		if block == "pending" {
			read := p.pendingReads.Add(1)
			if p.admitted == 1 {
				switch read {
				case 1:
					return 0, pqNonceMethodUnavailable{}
				case 2:
					return 0, errors.New("temporarily unavailable")
				}
			}
			if p.delayReceipts && read == 1 {
				return 0, nil
			}
			return hexutil.Uint64(p.admitted), nil
		}
		return 0, nil
	}
	if block == "latest" {
		return 1, nil
	}
	return 3, nil
}

func (p *pqTestRPC) SendRawTransaction(raw hexutil.Bytes) (common.Hash, error) {
	if len(raw) != 0 && raw[0] == pqBatchTag {
		var members [][]byte
		if err := rlp.DecodeBytes(raw[1:], &members); err != nil {
			return common.Hash{}, err
		}
		for i, member := range members {
			if len(member) == 0 || member[0] != pqBatchType {
				return common.Hash{}, fmt.Errorf("expected chapter 05 batch member")
			}
			if !p.ambiguous || i < p.admitted {
				p.wire <- crypto.Keccak256Hash(member)
			}
		}
		if p.ambiguous {
			return common.Hash{}, errors.New("lost batch response")
		}
		return crypto.Keccak256Hash(members[0]), nil
	}
	if len(raw) == 0 || raw[0] != pqAuthType {
		return common.Hash{}, fmt.Errorf("expected PQ wire bytes")
	}
	hash := crypto.Keccak256Hash(raw)
	p.wire <- hash
	return hash, nil
}

func (p *pqTestRPC) GetBlockReceipts(block string) []map[string]any {
	if block != "0x2" && !(p.delayReceipts && block == "0x3") {
		return []map[string]any{}
	}
	hashes := *p.hashes.Load()
	if p.delayReceipts {
		if block == "0x2" {
			hashes = hashes[:1]
		} else {
			hashes = hashes[1:]
		}
	}
	var receipts []map[string]any
	for _, hash := range hashes {
		receipts = append(receipts, map[string]any{"transactionHash": hash, "status": "0x1"})
	}
	return receipts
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
		name       string
		size       int
		sends      int
		sameSender bool
		tps        rate.Limit
		admitted   int // -1 is an unambiguous send
	}{
		{"single", 1, 1, false, rate.Inf, -1},
		{"rpc-batched", 2, 24, false, rate.Inf, -1},
		{"chapter-05-batched", 1, 6, true, rate.Inf, -1},
		{"chapter-05-batched-at-finite-rate", 1, 6, true, 10, -1},
		{"chapter-05-never-admitted", 1, 3, true, rate.Inf, 0},
		{"chapter-05-admitted-prefix", 1, 3, true, rate.Inf, 1},
		{"chapter-05-admitted-with-delayed-receipts", 1, 3, true, rate.Inf, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sameSender {
				t.Setenv("SETH_PQLOAD_AUTH", "mldsa44")
				t.Setenv("SETH_PQLOAD_BATCH_SIZE", "3")
			}
			if tc.admitted >= 0 {
				shortenNonceSettle(t)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			api := &pqTestRPC{wire: make(chan common.Hash, tc.sends), heads: make(chan *ethtypes.Header, 2),
				ambiguous: tc.admitted >= 0, admitted: tc.admitted, delayReceipts: tc.admitted == tc.sends}
			var requests, fullBatches, chapterBatches atomic.Int64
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
				if bytes.Contains(body, []byte(`"eth_sendRawTransaction"`)) {
					if bytes.Contains(body, []byte(`"0x75`)) {
						chapterBatches.Add(1)
					}
					if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) != (tc.size > 1) {
						http.Error(w, "unexpected JSON-RPC submission mode", http.StatusBadRequest)
						return
					}
					if tc.size > 1 {
						var calls []json.RawMessage
						if err := json.Unmarshal(body, &calls); err != nil {
							http.Error(w, err.Error(), http.StatusBadRequest)
							return
						}
						if len(calls) == tc.size {
							fullBatches.Add(1)
						}
						// Hold initial requests so more signed sends can queue behind them.
						if requests.Add(1) <= 4 {
							time.Sleep(50 * time.Millisecond)
						}
					}
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				server.ServeHTTP(w, r)
			}))
			defer endpoint.Close()
			settings := config.DefaultSettings()
			settings.SendBatchSize = tc.size
			settings.MaxInFlight = 8
			cfg := &config.LoadConfig{ChainID: 713799, SeiChainID: "test-chain", Endpoints: []string{endpoint.URL}, Settings: &settings}
			collector := stats.NewCollector()
			tracker := stats.NewOutcomeTracker(cfg.SeiChainID, time.Minute, tc.sends, 1, collector)
			sender := NewShardedSender(cfg, rate.NewLimiter(tc.tps, 1), collector, tracker)
			var account types.Account
			var discarded []uint64
			if tc.sameSender {
				account = types.NewAccount(true)
				for i := range tc.sends {
					tx := unsignedLoadTx(account, uint64(i))
					tx.Scenario.Operation = "transfer"
					if api.ambiguous {
						tx.Scenario.OnDiscard = func() { discarded = append(discarded, uint64(i)) }
					}
					require.NoError(t, sender.Send(ctx, tx))
				}
			}
			run := make(chan error, 2)
			started := time.Now()
			go func() { run <- tracker.Run(ctx, endpoint.URL) }()
			go func() { run <- sender.Run(ctx) }()
			defer func() {
				cancel()
				for range 2 {
					require.ErrorIs(t, <-run, context.Canceled)
				}
			}()
			if !tc.sameSender {
				for range tc.sends {
					tx := unsignedLoadTx(types.NewAccount(true), 0)
					tx.Scenario.Operation = "transfer"
					require.NoError(t, sender.Send(ctx, tx))
				}
			}
			require.NoError(t, sender.Flush(ctx))
			if tc.sameSender {
				require.EqualValues(t, tc.sends/3, chapterBatches.Load())
			}
			wantHashes := tc.sends
			if api.ambiguous {
				require.GreaterOrEqual(t, api.pendingReads.Load(), int32(3))
				require.EqualValues(t, tc.admitted, sender.Nonce(account))
				var wantDiscarded []uint64
				for i := tc.sends - 1; i >= tc.admitted; i-- {
					wantDiscarded = append(wantDiscarded, uint64(i))
				}
				require.Equal(t, wantDiscarded, discarded)
				if tc.admitted < tc.sends {
					next := unsignedLoadTx(account, uint64(tc.admitted))
					next.Scenario.Operation = "transfer"
					require.NoError(t, sender.Send(ctx, next))
					require.NoError(t, sender.Flush(ctx))
					require.EqualValues(t, tc.admitted+1, sender.Nonce(account))
					wantHashes = tc.admitted + 1
				}
			}
			if tc.tps != rate.Inf {
				minimum := time.Duration(float64(tc.sends-1) / float64(tc.tps) * float64(time.Second))
				require.GreaterOrEqual(t, time.Since(started), minimum,
					"each batch member must consume its own permit")
			}
			if tc.size > 1 {
				require.Positive(t, fullBatches.Load(), "no two PQ envelopes shared a batch")
			}
			hashes := make([]common.Hash, 0, wantHashes)
			seen := make(map[common.Hash]bool)
			for range wantHashes {
				select {
				case hash := <-api.wire:
					require.False(t, seen[hash], "duplicate PQ envelope")
					seen[hash] = true
					hashes = append(hashes, hash)
				case <-ctx.Done():
					t.Fatal("missing PQ envelope on RPC")
				}
			}
			api.hashes.Store(&hashes)
			require.Eventually(t, func() bool { return tracker.Summary().InflightAtShutdown == uint64(len(hashes)) }, time.Second, time.Millisecond)
			for _, n := range []int64{1, 2} {
				api.heads <- &ethtypes.Header{Number: big.NewInt(n), Difficulty: big.NewInt(0)}
			}
			if api.delayReceipts {
				require.Eventually(t, func() bool { return tracker.Summary().Included == 1 }, time.Second, time.Millisecond)
				api.heads <- &ethtypes.Header{Number: big.NewInt(3), Difficulty: big.NewInt(0)}
			}
			require.Eventually(t, func() bool { return tracker.Summary().Included == uint64(len(hashes)) }, time.Second, time.Millisecond)
		})
	}
}

func TestPQAuthDoesNotFallBackForUnsupportedValue(t *testing.T) {
	t.Setenv("SETH_PQLOAD_MLDSA65", "1")
	t.Setenv("SETH_PQLOAD_AUTH", "")
	require.NotNil(t, pqSignerFromEnv())
	t.Setenv("SETH_PQLOAD_AUTH", "unsupported")
	require.Nil(t, pqSignerFromEnv())
	require.EqualError(t, CheckPQConfig(t.Context(), nil), `unsupported PQ authorization "unsupported"`)
}

func TestPQBatchKeepsUngrantedNoncesQueued(t *testing.T) {
	for _, granted := range []int{1, 2} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(granted)*time.Second-time.Millisecond)
			defer cancel()
			limiter := rate.NewLimiter(1, 1)
			queue := NewTxsQueue(3)
			account := types.NewAccount(true)
			for nonce := range uint64(3) {
				require.NoError(t, queue.Push(ctx, unsignedLoadTx(account, nonce)))
			}
			require.NoError(t, limiter.Wait(ctx))
			head, err := queue.PopReady(ctx)
			require.NoError(t, err)
			started := time.Now()
			unit := queue.pacePQBatch(ctx, head, 3, limiter.Wait)
			require.Equal(t, time.Duration(granted-1)*time.Second, time.Since(started))
			require.NoError(t, ctx.Err(), "the permitted prefix must proceed before the deadline")
			require.Len(t, unit, granted)
			require.Same(t, head, unit[0])
			if granted > 1 {
				require.NoError(t, (&pqSigner{use44: true}).signBatch(unit, big.NewInt(713799)))
				head.SendAttempts++
				queue.Requeue(account.Address)
				head, err = queue.PopReady(ctx)
				require.NoError(t, err)
				require.Empty(t, queue.pacePQBatch(ctx, head, 3, limiter.Wait),
					"a signed retry cannot send a prefix before the deadline")
				retryCtx := t.Context()
				require.NoError(t, limiter.Wait(retryCtx)) // the dispatcher's retry head permit
				started = time.Now()
				require.Equal(t, unit, queue.pacePQBatch(retryCtx, head, 3, limiter.Wait))
				require.Equal(t, time.Duration(len(unit)-1)*time.Second, time.Since(started),
					"a signed retry still needs permits for its tail")
			}
			queue.PopSent(account.Address)
			ctx = t.Context()
			for nonce := uint64(granted); nonce < 3; nonce++ {
				next, err := queue.PopReady(ctx)
				require.NoError(t, err)
				require.Equal(t, nonce, next.EthTx.Nonce())
				require.Zero(t, next.SendAttempts)
				require.Empty(t, next.SignedRaw)
				queue.PopSent(account.Address)
			}
			require.NoError(t, queue.WaitUntilEmpty(ctx))
		})
	}
}

func TestPQBatchCancelsPendingTailPermit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		limiter := rate.NewLimiter(1, 1)
		queue := NewTxsQueue(2)
		account := types.NewAccount(true)
		for nonce := range uint64(2) {
			require.NoError(t, queue.Push(ctx, unsignedLoadTx(account, nonce)))
		}
		require.NoError(t, limiter.Wait(ctx))
		head, err := queue.PopReady(ctx)
		require.NoError(t, err)
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()
		started := time.Now()
		require.Equal(t, []*types.LoadTx{head}, queue.pacePQBatch(ctx, head, 2, limiter.Wait))
		require.Equal(t, 100*time.Millisecond, time.Since(started))
		require.NoError(t, limiter.Wait(t.Context()))
		require.Equal(t, time.Second, time.Since(started), "cancel must release the reserved permit")
	})
}

func TestPQSenderRequeuesRetryWithoutTailPermit(t *testing.T) {
	t.Setenv("SETH_PQLOAD_AUTH", "mldsa44")
	t.Setenv("SETH_PQLOAD_BATCH_SIZE", "2")
	synctest.Test(t, func(t *testing.T) {
		settings := config.DefaultSettings()
		settings.DryRun = true
		settings.MaxInFlight = 3
		cfg := &config.LoadConfig{ChainID: 713799, SeiChainID: "test-chain", Settings: &settings}
		limiter := rate.NewLimiter(rate.Inf, 1)
		sender := NewShardedSender(cfg, limiter, stats.NewCollector(), nil)

		account := types.NewAccount(true)
		unit := []*types.LoadTx{unsignedLoadTx(account, 0), unsignedLoadTx(account, 1)}
		require.NoError(t, (&pqSigner{use44: true}).signBatch(unit, cfg.GetChainID()))
		for _, tx := range unit {
			tx.SendAttempts = 1
			require.NoError(t, sender.Send(t.Context(), tx))
		}
		other := unsignedLoadTx(types.NewAccount(true), 0)
		require.NoError(t, sender.Send(t.Context(), other))

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		done := make(chan error, 1)
		tailWaits := 0
		go func() {
			done <- sender.run(ctx, func(ctx context.Context) error {
				tailWaits++
				if tailWaits == 1 {
					return rate.NewLimiter(0, 0).Wait(ctx)
				}
				return limiter.Wait(ctx)
			})
		}()
		defer func() {
			cancel()
			<-done
		}()
		require.NoError(t, sender.Flush(ctx))
		require.Equal(t, 2, tailWaits)
		for _, tx := range unit {
			require.EqualValues(t, 2, tx.SendAttempts)
		}
		require.EqualValues(t, 1, other.SendAttempts)
	})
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
	if err != nil || onWire.Sender != from || len(onWire.AuthorizationList) != 0 {
		c.t.Fatal("sender or authorization mismatch")
	}
	var surcharge uint64 = 135460
	if c.pq.use44 {
		surcharge = 81236
	}
	if onWire.Gas != classical.Gas()+surcharge {
		c.t.Fatalf("wrong PQ surcharge: %d", onWire.Gas-classical.Gas())
	}
	normalized := ethtypes.NewTx(&ethtypes.DynamicFeeTx{
		ChainID: onWire.ChainID, Nonce: onWire.Nonce, Gas: onWire.Gas - surcharge,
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
				ChainID: onWire.ChainID, Nonce: onWire.Nonce, Gas: onWire.Gas - surcharge,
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
	t.Run("mldsa65", func(t *testing.T) {
		comparePinnedGeneratorBodies(t, pqSigner{}, os.Getenv("PQLOAD_TEST_VECTORS"))
	})
	t.Run("mldsa44", func(t *testing.T) {
		comparePinnedGeneratorBodies(t, pqSigner{use44: true}, os.Getenv("PQLOAD_TEST_VECTORS_44"))
	})
}

func TestPQBatchParityVector(t *testing.T) {
	t.Run("mldsa44", func(t *testing.T) {
		writePQBatchParityVector(t, pqSigner{use44: true}, os.Getenv("PQLOAD_TEST_BATCH_VECTOR"))
	})
	t.Run("mldsa65", func(t *testing.T) {
		writePQBatchParityVector(t, pqSigner{}, os.Getenv("PQLOAD_TEST_BATCH_VECTOR_65"))
	})
}

func writePQBatchParityVector(t *testing.T, signer pqSigner, path string) {
	t.Helper()
	chainID := big.NewInt(713799)
	account, err := types.DeriveAccount("parity-test", 0, 1, true)
	require.NoError(t, err)
	signing := ethtypes.LatestSignerForChainID(chainID)
	members := make([]*types.LoadTx, 3)
	var classical [][]byte
	for i := range members {
		to := common.BigToAddress(big.NewInt(int64(i + 1)))
		members[i] = unsignedLoadTx(account, 127+uint64(i))
		members[i].EthTx = ethtypes.NewTx(&ethtypes.DynamicFeeTx{
			ChainID: chainID, Nonce: members[i].EthTx.Nonce(), To: &to,
			Gas: 100000, GasFeeCap: big.NewInt(7), GasTipCap: big.NewInt(3),
		})
		signed, err := ethtypes.SignTx(members[i].EthTx, signing, account.PrivKey)
		require.NoError(t, err)
		raw, err := signed.MarshalBinary()
		require.NoError(t, err)
		classical = append(classical, raw)
	}
	require.NoError(t, signer.signBatch(members, chainID))
	require.EqualValues(t, len(members), members[0].PQBatchCount)
	if path != "" {
		file, err := os.Create(path)
		require.NoError(t, err)
		for _, raw := range classical {
			_, err := fmt.Fprintln(file, hex.EncodeToString(raw))
			require.NoError(t, err)
		}
		_, err = fmt.Fprintln(file, hex.EncodeToString(members[0].PQBatchRaw))
		require.NoError(t, err)
		require.NoError(t, file.Close())
	}
}

func comparePinnedGeneratorBodies(t *testing.T, pq pqSigner, path string) {
	var vectors *os.File
	if path != "" {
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
				comparison := &compareBodies{t: t, pq: pq, left: tc.n, ops: map[string]int{}}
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
