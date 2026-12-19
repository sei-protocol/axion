"""Install the PQ signing hook into a disposable pinned sei-load build tree."""

from pathlib import Path


def replace(path, old, new):
    path = Path(path)
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"unexpected pinned source in {path}: {old!r}")
    path.write_text(source.replace(old, new))


replace("sender/sharded_sender.go", "signer := ethtypes.LatestSignerForChainID(ss.cfg.GetChainID())", """
	chainID := ss.cfg.GetChainID()
	signer := ethtypes.LatestSignerForChainID(chainID)
	pq := pqSignerFromEnv()
	pqBatch, err := pqBatchSize()
	if err != nil {
		return err
	}""".strip())
replace("sender/sharded_sender.go", """			g.Go(func() error {
				// Sign the transaction.""", """			unit := []*types.LoadTx{tx}
			if pqBatch > 1 && tx.Scenario.Sender.Tracked {
				// Pace the tail before the dispatch loop reserves the next head.
				unit = ss.queue.pacePQBatch(ctx, tx, pqBatch, ss.limiter.Wait)
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			g.Go(func() error {
				// Sign the transaction.""")
replace("sender/sharded_sender.go", """					signedTx, err := ethtypes.SignTx(tx.EthTx, signer, tx.Scenario.Sender.PrivKey)
					signing.Release(1)
					if err != nil {
						return fmt.Errorf("sign tx: %w", err)
					}
					tx.EthTx = signedTx""", """					var err error
					if len(unit) > 1 {
						err = pq.signBatch(unit, chainID)
					} else if pq != nil {
						tx.SignedRaw, err = pq.sign(tx.EthTx, chainID, tx.Scenario.Sender)
					} else {
						tx.EthTx, err = ethtypes.SignTx(tx.EthTx, signer, tx.Scenario.Sender.PrivKey)
					}
					signing.Release(1)
					if err != nil {
						return fmt.Errorf("sign tx: %w", err)
					}
					if len(unit) > 1 {
						pqBatchesFormed.Add(ctx, 1)
						pqBatchMembers.Add(ctx, int64(len(unit)))
					}""")
replace("sender/sharded_sender.go", """				tx.SendAttempts++
				if err := client.Send(ctx, tx); err != nil {""", """				for _, member := range unit {
					member.SendAttempts++
				}
				var sendErr error
				if len(unit) > 1 {
					sendErr = client.sendPQBatch(ctx, unit)
				} else {
					sendErr = client.Send(ctx, tx)
				}
				if err := sendErr; err != nil {""")
replace("sender/sharded_sender.go", "ss.inclusion.Submit(ctx, tx)", """for _, member := range unit {
						ss.inclusion.Submit(ctx, member)
					}""")
replace("sender/sharded_sender.go", """					nonce, err := ss.recoverNonce(ctx, client, addr)""", """					// An ambiguous batch may still be queued for execution. Let its receipts
					// settle the outcome while pending-nonce reads govern recovery.
					if len(unit) > 1 && !refused {
						ss.queue.trackAmbiguousPQBatch(addr, unit)
						for _, member := range unit {
							if ss.inclusion != nil {
								ss.inclusion.Submit(ctx, member)
							}
						}
						ss.queue.PopSent(addr)
						return nil
					}
					nonce, err := ss.recoverNonce(ctx, client, addr)""")
replace("sender/sharded_sender.go", """					log.Printf("resetting %v nonce from %v to %v", addr, tx.EthTx.Nonce(), nonce)
					ss.queue.Reset(addr, nonce, refused)""", """					log.Printf("resetting %v nonce from %v to %v", addr, tx.EthTx.Nonce(), nonce)
					ss.queue.reset(addr, nonce, refused, true)""")
replace("sender/txs_queue.go", "firstNonce uint64", """firstNonce uint64
	ambiguousBatch *ambiguousPQBatch""")
replace("sender/txs_queue.go", """func (q *TxsQueue) Reset(addr common.Address, nonce uint64, headRefused bool) {""", """func (q *TxsQueue) Reset(addr common.Address, nonce uint64, headRefused bool) {
	q.reset(addr, nonce, headRefused, false)
}

func (q *TxsQueue) reset(addr common.Address, nonce uint64, headRefused, pendingKnown bool) {""")
replace("sender/txs_queue.go", """		state.firstNonce = nonce
		state.nextNonce = nonce""", """		nonce = state.recoverPQNonce(nonce, pendingKnown)
		state.firstNonce = nonce
		state.nextNonce = nonce""")
replace("sender/txs_queue.go", """	delete(q.txs, an)
	state.firstNonce += 1""", """	count := max(uint64(1), tx.PQBatchCount)
	for i := range count {
		delete(q.txs, addrNonce{addr, an.nonce + i})
	}
	state.firstNonce += count""")
replace("sender/txs_queue.go", """	// Newest first, so a scenario undoing each discard reverses its generation.""", """	count := uint64(1)
	if head := q.txs[addrNonce{addr, state.firstNonce}]; head != nil {
		count = max(count, head.PQBatchCount)
	}
	// Newest first, so a scenario undoing each discard reverses its generation.""")
replace("sender/txs_queue.go", """		// Only the head was offered to the chain. A refused head never ran, even
		// when the chain's nonce is past it: another transaction took that nonce.
		isHead := an.nonce == state.firstNonce
		if !isHead || headRefused || an.nonce >= nonce {""", """		// A refused unit never ran, even if a different transaction took its nonce.
		wasOffered := an.nonce-state.firstNonce < count
		if !wasOffered || headRefused || an.nonce >= nonce {""")
replace("sender/eth_client.go", "id int, tx *ethtypes.Transaction) error {\n\traw, err := tx.MarshalBinary()",
        "id int, tx *types.LoadTx) error {\n\traw, err := tx.Raw()")
replace("sender/eth_client.go", "\ts := &batchedSend{raw: hexutil.Encode(raw), done: make(chan error, 1)}",
        """	return c.sendBatchedRaw(ctx, id, raw)
}

func (c *ethClient) sendBatchedRaw(ctx context.Context, id int, raw []byte) error {
	s := &batchedSend{raw: hexutil.Encode(raw), done: make(chan error, 1)}""")
replace("sender/eth_client.go", 'ethtypes "github.com/ethereum/go-ethereum/core/types"\n\t', "")
replace("sender/eth_client.go", "err = c.sendBatched(ctx, id, tx.EthTx)", """err = c.sendBatched(ctx, id, tx)
	} else if tx.SignedRaw != nil {
		err = c.clients[id].Client().CallContext(ctx, nil, "eth_sendRawTransaction", hexutil.Encode(tx.SignedRaw))""")
replace("sender/eth_client.go", "\tsendLatency.Record(ctx, time.Since(start).Seconds(),", """	return c.recordSend(ctx, tx, start, err)
}

func (c *ethClient) recordSend(ctx context.Context, tx *types.LoadTx, start time.Time, err error) error {
	sendLatency.Record(ctx, time.Since(start).Seconds(),""")
replace("types/scenario.go", 'ethtypes "github.com/ethereum/go-ethereum/core/types"',
        'ethtypes "github.com/ethereum/go-ethereum/core/types"\n\t"github.com/ethereum/go-ethereum/crypto"')
replace("types/scenario.go", "EthTx    *ethtypes.Transaction", """EthTx    *ethtypes.Transaction
	SignedRaw []byte
	PQBatchRaw []byte
	PQBatchCount uint64
	OnPQIncluded func()""")
replace("types/scenario.go", "// JSONRPCRequest represents", """// Raw returns the signed envelope used for submission.
func (tx *LoadTx) Raw() ([]byte, error) {
	if tx.SignedRaw != nil {
		return tx.SignedRaw, nil
	}
	return tx.EthTx.MarshalBinary()
}

// Hash identifies that same envelope for receipt tracking.
func (tx *LoadTx) Hash() common.Hash {
	if tx.SignedRaw != nil {
		return crypto.Keccak256Hash(tx.SignedRaw)
	}
	return tx.EthTx.Hash()
}

// JSONRPCRequest represents""")
replace("stats/outcome_tracker.go", "hash := tx.EthTx.Hash()", "hash := tx.Hash()")
replace("stats/outcome_tracker.go", "result := resolvedOutcome{", "result := resolvedOutcome{\n\t\t\tonPQIncluded: e.tx.OnPQIncluded,")
replace("stats/outcome_tracker.go", "type resolvedOutcome struct {", "type resolvedOutcome struct {\n\tonPQIncluded func()")
replace("stats/outcome_tracker.go", """	for _, r := range resolved {
		t.report(ctx, r.outcome, r.scenario)
		if r.outcome == OutcomeCommitted""", """	for _, r := range resolved {
		if r.onPQIncluded != nil {
			r.onPQIncluded()
		}
		t.report(ctx, r.outcome, r.scenario)
		if r.outcome == OutcomeCommitted""")
replace("types/account.go", """	var index [16]byte
	binary.BigEndian.PutUint64(index[:8], uint64(shard))
	result := make([]Account, n)
	for i := range result {
		binary.BigEndian.PutUint64(index[8:], uint64(i))
		key, err := crypto.ToECDSA(crypto.Keccak256([]byte("seiload/accounts/"), []byte(seed), index[:]))
		if err != nil {
			return nil, fmt.Errorf("derive account %d of shard %d: %w", i, shard, err)
		}
		result[i] = AccountFromKey(key, tracked)
	}
	return result, nil
}""", """	result := make([]Account, n)
	for i := range result {
		account, err := DeriveAccount(seed, shard, i, tracked)
		if err != nil {
			return nil, err
		}
		result[i] = account
	}
	return result, nil
}

// DeriveAccount derives a single seeded account without allocating the pool.
func DeriveAccount(seed string, shard, i int, tracked bool) (Account, error) {
	var index [16]byte
	binary.BigEndian.PutUint64(index[:8], uint64(shard))
	binary.BigEndian.PutUint64(index[8:], uint64(i))
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte("seiload/accounts/"), []byte(seed), index[:]))
	if err != nil {
		return Account{}, fmt.Errorf("derive account %d of shard %d: %w", i, shard, err)
	}
	return AccountFromKey(key, tracked), nil
}""")
replace("main.go", "func main() {", """func main() {
	if len(os.Args) == 2 && os.Args[1] == "--seth-pqload-adapter-version" {
		fmt.Println("seth-pqload-pq-v2")
		return
	}""")
replace("main.go", "if err := logRunPlan(cfg); err != nil {", """if os.Getenv("SETH_PQLOAD_AUTH") != "" || os.Getenv("SETH_PQLOAD_MLDSA65") == "1" {
		if err := sender.CheckPQConfig(ctx, cfg); err != nil {
			return err
		}
	}
	if err := logRunPlan(cfg); err != nil {""")
