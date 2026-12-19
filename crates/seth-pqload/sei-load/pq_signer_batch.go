package sender

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"os"
	"strconv"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/sei-protocol/sei-load/types"
	"go.opentelemetry.io/otel/metric"
)

const (
	pqBatchType = 0x74
	pqBatchTag  = 0x75
)

var (
	pqBatchesFormed = must(meter.Int64Counter("pq_batches_formed",
		metric.WithDescription("Newly signed chapter 05 batches"),
		metric.WithUnit("{batches}")))
	pqBatchMembers = must(meter.Int64Counter("pq_batch_members",
		metric.WithDescription("Transactions in newly signed chapter 05 batches"),
		metric.WithUnit("{transactions}")))
)

func pqBatchSize() (int, error) {
	value := os.Getenv("SETH_PQLOAD_BATCH_SIZE")
	if value == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 2 || n > 16 || pqSignerFromEnv() == nil {
		return 0, fmt.Errorf("chapter 05 batching (0x74) requires PQ auth and a batch size between 2 and 16")
	}
	return n, nil
}

func pqTyped(tag byte, fields any) ([]byte, error) {
	encoded, err := rlp.EncodeToBytes(fields)
	if err != nil {
		return nil, err
	}
	return append([]byte{tag}, encoded...), nil
}

func batchFields(body pqBody, first uint64, count uint64) []any {
	return []any{body.ChainID, body.Nonce, body.Tip, body.Fee, body.Gas,
		body.To, body.Value, body.Data, body.AccessList, body.AuthorizationList,
		body.Sender, body.Algorithm, first, count, body.Hash}
}

func pqBatchRoot(level []common.Hash) common.Hash {
	level = append([]common.Hash(nil), level...)
	for len(level) > 1 {
		for i := 0; i < len(level); i += 2 {
			level[i/2] = level[i]
			if i+1 < len(level) {
				level[i/2] = crypto.Keccak256Hash([]byte{pqBatchTag}, level[i][:], level[i+1][:])
			}
		}
		level = level[:(len(level)+1)/2]
	}
	return level[0]
}

func (s *pqSigner) signBatch(txs []*types.LoadTx, chainID *big.Int) error {
	count := uint64(len(txs))
	if count < 2 || count > 16 {
		return fmt.Errorf("invalid PQ batch size %d", count)
	}
	first := txs[0].EthTx.Nonce()
	if first > math.MaxUint64-count {
		return fmt.Errorf("PQ batch nonce range overflows")
	}
	sender := txs[0].Scenario.Sender
	id, size, verifyGas := s.parameters()
	fields := make([][]any, count)
	leaves := make([]common.Hash, count)
	leafBytes := make([]byte, 32*count)
	authBytes := rlp.BytesSize(sender.Address[:]) + uint64(2+rlp.IntSize(first)+rlp.IntSize(count))
	for i, tx := range txs {
		if tx.Scenario.Sender.Address != sender.Address || tx.EthTx.Nonce() != first+uint64(i) {
			return fmt.Errorf("PQ batch must contain consecutive nonces from the same sender")
		}
		surcharge := authByteGas*(authBytes+1) + 100
		if i == 0 {
			surcharge = authByteGas*(authBytes+size+3+rlp.BytesSize(leafBytes)) + 100 + verifyGas + bindingGas
		}
		body, err := pqTransactionBody(tx.EthTx, chainID, sender.Address, id, surcharge)
		if err != nil {
			return err
		}
		fields[i] = batchFields(body, first, count)
		unsigned, err := pqTyped(pqBatchType, fields[i])
		if err != nil {
			return err
		}
		leaves[i] = crypto.Keccak256Hash(unsigned)
		copy(leafBytes[32*i:], leaves[i][:])
	}
	root := pqBatchRoot(leaves)
	message, err := pqTyped(pqBatchTag, []any{chainID, sender.Address, id, first, count, uint8(keccakID), root})
	if err != nil {
		return err
	}
	key, err := s.key(sender)
	if err != nil {
		return err
	}
	sig, err := key.SignDeterministic(crypto.Keccak256(message), &mldsa.Options{Context: "SEI_SIP_5_V1"})
	if err != nil {
		return err
	}
	members := make([][]byte, count)
	for i, body := range fields {
		if i == 0 {
			body = append(body, sig, leafBytes)
		} else {
			body = append(body, []byte(nil))
		}
		members[i], err = pqTyped(pqBatchType, body)
		if err != nil {
			return err
		}
	}
	batch, err := pqTyped(pqBatchTag, members)
	if err != nil {
		return err
	}
	for i, tx := range txs {
		tx.SignedRaw = members[i]
	}
	txs[0].PQBatchRaw = batch
	txs[0].PQBatchCount = count
	return nil
}

// pqBatch takes a snapshot of the popped sender's consecutive queued entries.
// The head stays popped until the whole unit is accepted, requeued, or reset.
func (q *TxsQueue) pqBatch(head *types.LoadTx, maxSize int) []*types.LoadTx {
	q.mu.Lock()
	defer q.mu.Unlock()
	addr := head.Scenario.Sender.Address
	state := q.byAddr[addr]
	size := min(uint64(maxSize), state.nextNonce-state.firstNonce)
	if head.PQBatchCount != 0 {
		size = head.PQBatchCount
	} else if head.SendAttempts != 0 {
		size = 1
	}
	txs := make([]*types.LoadTx, size)
	for i := range txs {
		txs[i] = q.txs[addrNonce{addr, state.firstNonce + uint64(i)}]
	}
	return txs
}

func (q *TxsQueue) pacePQBatch(ctx context.Context, head *types.LoadTx, maxSize int, wait func(context.Context) error) []*types.LoadTx {
	unit := q.pqBatch(head, maxSize)
	for i := 1; i < len(unit); i++ {
		if err := wait(ctx); err != nil {
			if head.PQBatchCount != 0 {
				// A signed retry cannot be split.
				return nil
			}
			// Only the head was popped; the ungranted suffix stays queued.
			return unit[:i]
		}
	}
	return unit
}

func (ss *ShardedSender) reconcilePQBatch(ctx context.Context, client *ethClient, addr common.Address, unit []*types.LoadTx) error {
	nonce, err := ss.recoverPQBatchNonce(ctx, client, addr)
	if err != nil {
		return err
	}
	last := unit[len(unit)-1].EthTx.Nonce()
	if _, err := ss.awaitNonceBeyond(ctx, client, addr, last, nonce); err != nil {
		return err
	}
	nonce, err = ss.recoverPQBatchNonce(ctx, client, addr)
	if err != nil {
		return err
	}
	for _, member := range unit {
		if member.EthTx.Nonce() >= nonce {
			break
		}
		if ss.inclusion != nil {
			ss.inclusion.Submit(ctx, member)
		}
	}
	if nonce == last+1 {
		ss.queue.PopSent(addr)
	} else {
		ss.queue.Reset(addr, nonce, false)
	}
	return nil
}

func (ss *ShardedSender) recoverPQBatchNonce(ctx context.Context, client *ethClient, addr common.Address) (uint64, error) {
	for delay := nonceRetryInterval; ; delay = min(2*delay, maxNonceRetryInterval) {
		nonce, err := ss.recoverNonce(ctx, client, addr)
		if !errors.Is(err, errNonceUnavailable) {
			return nonce, err
		}
		if nonceGiveUps.report(addr) {
			log.Printf("%v: %v; retrying PQ batch reconciliation without changing its queue", addr, err)
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (c *ethClient) sendPQBatch(ctx context.Context, txs []*types.LoadTx) error {
	head := txs[0]
	id := c.clientID(head.Scenario.Sender.Address)
	start := time.Now()
	for _, tx := range txs {
		if tx.FirstSendTime.IsZero() {
			tx.FirstSendTime = start
		}
		tx.AttemptedSendTime = start
	}
	var err error
	if c.cfg.DryRun {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			err = ctx.Err()
		}
	} else if c.pending != nil {
		err = c.sendBatchedRaw(ctx, id, head.PQBatchRaw)
	} else {
		err = c.clients[id].Client().CallContext(ctx, nil, "eth_sendRawTransaction", hexutil.Encode(head.PQBatchRaw))
	}
	for _, tx := range txs {
		c.recordSend(ctx, tx, start, err)
	}
	return err
}
