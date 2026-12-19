"""Install the PQ signing hook into a disposable pinned sei-load build tree."""

from pathlib import Path


def replace(path, old, new):
    path = Path(path)
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"unexpected pinned source in {path}: {old!r}")
    path.write_text(source.replace(old, new))


replace("sender/sharded_sender.go", '\t"log"', '\t"log"\n\t"os"')
replace("sender/sharded_sender.go", "signer := ethtypes.LatestSignerForChainID(ss.cfg.GetChainID())", """
	chainID := ss.cfg.GetChainID()
	signer := ethtypes.LatestSignerForChainID(chainID)
	var pq *pqSigner
	if os.Getenv("SETH_PQLOAD_MLDSA65") == "1" {
		pq = new(pqSigner)
	}""".strip())
replace("sender/sharded_sender.go", """					signedTx, err := ethtypes.SignTx(tx.EthTx, signer, tx.Scenario.Sender.PrivKey)
					signing.Release(1)
					if err != nil {
						return fmt.Errorf("sign tx: %w", err)
					}
					tx.EthTx = signedTx""", """					var err error
					if pq != nil {
						tx.SignedRaw, err = pq.sign(tx.EthTx, chainID, tx.Scenario.Sender)
					} else {
						tx.EthTx, err = ethtypes.SignTx(tx.EthTx, signer, tx.Scenario.Sender.PrivKey)
					}
					signing.Release(1)
					if err != nil {
						return fmt.Errorf("sign tx: %w", err)
					}""")
replace("sender/eth_client.go", "id int, tx *ethtypes.Transaction) error {\n\traw, err := tx.MarshalBinary()",
        "id int, tx *types.LoadTx) error {\n\traw, err := tx.Raw()")
replace("sender/eth_client.go", 'ethtypes "github.com/ethereum/go-ethereum/core/types"\n\t', "")
replace("sender/eth_client.go", "err = c.sendBatched(ctx, id, tx.EthTx)", """err = c.sendBatched(ctx, id, tx)
	} else if tx.SignedRaw != nil {
		err = c.clients[id].Client().CallContext(ctx, nil, "eth_sendRawTransaction", hexutil.Encode(tx.SignedRaw))""")
replace("types/scenario.go", 'ethtypes "github.com/ethereum/go-ethereum/core/types"',
        'ethtypes "github.com/ethereum/go-ethereum/core/types"\n\t"github.com/ethereum/go-ethereum/crypto"')
replace("types/scenario.go", "EthTx    *ethtypes.Transaction", """EthTx    *ethtypes.Transaction
	SignedRaw []byte""")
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
		fmt.Println("seth-pqload-mldsa65-v2")
		return
	}""")
replace("main.go", "if err := logRunPlan(cfg); err != nil {", """if os.Getenv("SETH_PQLOAD_MLDSA65") == "1" {
		if err := sender.CheckPQConfig(ctx, cfg); err != nil {
			return err
		}
	}
	if err := logRunPlan(cfg); err != nil {""")
