// Prints seeded random BUD trees, proofs, state proofs, and invalid wire
// encodings produced by sei-chain's giga/apphash/bud package so Axion can
// verify byte-exact parity. Run with parity/run.sh.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"slices"

	"github.com/sei-protocol/sei-chain/giga/apphash"
	"github.com/sei-protocol/sei-chain/giga/apphash/bud"
)

type budletJSON struct {
	Key              string `json:"key"`
	Value            string `json:"value"`
	Previous         string `json:"previous"`
	NotModifiedSince uint64 `json:"not_modified_since"`
}

type appHashDataJSON struct {
	ChainID     uint64 `json:"chain_id"`
	Height      uint64 `json:"height"`
	BlockHash   string `json:"block_hash"`
	StateHash   string `json:"state_hash"`
	BudHash     string `json:"bud_hash"`
	ReceiptHash string `json:"receipt_hash"`
	Previous    string `json:"previous"`
}

type proofCaseJSON struct {
	Key           string `json:"key"`
	BudProof      string `json:"bud_proof"`
	BudStateProof string `json:"bud_state_proof"`
}

type blockCaseJSON struct {
	Budlets     []budletJSON    `json:"budlets"`
	BudHash     string          `json:"bud_hash"`
	AppHash     string          `json:"app_hash"`
	AppHashData appHashDataJSON `json:"app_hash_data"`
	Proofs      []proofCaseJSON `json:"proofs"`
}

type invalidCaseJSON struct {
	Kind  string `json:"kind"`
	Bytes string `json:"bytes"`
}

type outputJSON struct {
	Blocks  []blockCaseJSON   `json:"blocks"`
	Invalid []invalidCaseJSON `json:"invalid"`
}

func randBytes(rng *rand.Rand, minLen, maxLen int) []byte {
	n := minLen
	if maxLen > minLen {
		n += rng.Intn(maxLen - minLen + 1)
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func randHash(rng *rand.Rand) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = byte(rng.Intn(256))
	}
	return h
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	seed := flag.Int64("seed", 1, "seed for random BUD parity blocks")
	count := flag.Int("count", 200, "number of blocks to generate")
	flag.Parse()

	rng := rand.New(rand.NewSource(*seed))
	// Always cover edge tree shapes first (starting with n=1 so -count 1 emits proofs and invalid cases), then random counts up to 64.
	fixedCounts := []int{1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33}

	out := outputJSON{
		Blocks:  []blockCaseJSON{},
		Invalid: []invalidCaseJSON{},
	}
	var sampleProofBytes, sampleStateProofBytes []byte
	var multiProofBytes, multiStateProofBytes []byte

	for i := 0; i < *count; i++ {
		var n int
		if i < len(fixedCounts) {
			n = fixedCounts[i]
		} else {
			n = rng.Intn(65)
		}

		height := uint64(i + 2)
		chainID := uint64(713715)
		if i%5 == 0 {
			chainID = uint64(1329)
		}

		// Generate n unique strictly ascending keys.
		seen := make(map[string]struct{}, n)
		keys := make([][]byte, 0, n)
		for len(keys) < n {
			k := randBytes(rng, 1, 32)
			ks := string(k)
			if _, dup := seen[ks]; dup {
				continue
			}
			seen[ks] = struct{}{}
			keys = append(keys, k)
		}
		slices.SortFunc(keys, bytes.Compare)

		budlets := make([]*bud.Budlet, n)
		bJSON := make([]budletJSON, n)
		for j, k := range keys {
			var val, prev []byte
			switch rng.Intn(5) {
			case 0:
				val = nil // delete
			case 1:
				val = []byte{0x00} // empty misc value
			default:
				val = append([]byte{0x00}, randBytes(rng, 1, 48)...)
			}
			var nms uint64
			switch rng.Intn(4) {
			case 0:
				prev = nil
				nms = 0
			case 1:
				prev = []byte{0x00}
				nms = uint64(rng.Int63n(int64(height)))
			default:
				prev = append([]byte{0x00}, randBytes(rng, 1, 48)...)
				nms = uint64(rng.Int63n(int64(height)))
			}
			b, err := bud.NewBudlet(k, val, prev, nms)
			must(err)
			budlets[j] = b
			bJSON[j] = budletJSON{
				Key:              hex.EncodeToString(k),
				Value:            hex.EncodeToString(val),
				Previous:         hex.EncodeToString(prev),
				NotModifiedSince: nms,
			}
		}

		treeHash, err := bud.ComputeBUDTreeHash(budlets)
		must(err)
		bh := bud.ComputeBUDHash(uint64(n), treeHash)

		blockHash := randHash(rng)
		stateHash := randHash(rng)
		receiptHash := randHash(rng)
		prevAppHash := randHash(rng)
		ah := apphash.NewAppHashData(chainID, height, blockHash, stateHash, bh, receiptHash, prevAppHash)
		appHash := ah.AppHash()

		bc := blockCaseJSON{
			Budlets: bJSON,
			BudHash: hex.EncodeToString(bh[:]),
			AppHash: hex.EncodeToString(appHash[:]),
			AppHashData: appHashDataJSON{
				ChainID:     chainID,
				Height:      height,
				BlockHash:   hex.EncodeToString(blockHash[:]),
				StateHash:   hex.EncodeToString(stateHash[:]),
				BudHash:     hex.EncodeToString(bh[:]),
				ReceiptHash: hex.EncodeToString(receiptHash[:]),
				Previous:    hex.EncodeToString(prevAppHash[:]),
			},
			Proofs: []proofCaseJSON{},
		}

		if n > 0 {
			// Sample first, middle, last, and one random index (deduplicated).
			idxs := []int{0, n / 2, n - 1, rng.Intn(n)}
			picked := make(map[int]struct{}, len(idxs))
			for _, idx := range idxs {
				if _, ok := picked[idx]; ok {
					continue
				}
				picked[idx] = struct{}{}
				p, found, err := bud.NewBUDProof(budlets, keys[idx])
				must(err)
				if !found {
					panic("expected key to be found in budlets")
				}
				pBytes := p.Serialize()
				sp, err := bud.NewBUDStateProof(ah, p)
				must(err)
				spBytes, err := sp.Serialize()
				must(err)
				if sampleProofBytes == nil {
					sampleProofBytes = pBytes
					sampleStateProofBytes = spBytes
				}
				if n >= 2 && multiProofBytes == nil {
					multiProofBytes = pBytes
					multiStateProofBytes = spBytes
				}
				bc.Proofs = append(bc.Proofs, proofCaseJSON{
					Key:           hex.EncodeToString(keys[idx]),
					BudProof:      hex.EncodeToString(pBytes),
					BudStateProof: hex.EncodeToString(spBytes),
				})
			}
		}

		out.Blocks = append(out.Blocks, bc)
	}

	// Build malformed proof and state-proof cases verified to fail in Go.
	addInvalid := func(kind string, raw []byte) {
		switch kind {
		case "bud_proof":
			if _, err := bud.DeserializeBUDProof(raw); err == nil {
				panic(fmt.Sprintf("Go unexpectedly accepted invalid bud_proof %x", raw))
			}
		case "bud_state_proof":
			if _, err := bud.DeserializeBUDStateProof(raw); err == nil {
				panic(fmt.Sprintf("Go unexpectedly accepted invalid bud_state_proof %x", raw))
			}
		default:
			panic(kind)
		}
		out.Invalid = append(out.Invalid, invalidCaseJSON{
			Kind:  kind,
			Bytes: hex.EncodeToString(raw),
		})
	}

	if sampleProofBytes != nil {
		addInvalid("bud_proof", nil)
		addInvalid("bud_proof", []byte{0x02})
		badVer := slices.Clone(sampleProofBytes)
		badVer[0] = 0x02
		addInvalid("bud_proof", badVer)
		badBudVer := slices.Clone(sampleProofBytes)
		badBudVer[1] = 0x02
		addInvalid("bud_proof", badBudVer)
		addInvalid("bud_proof", sampleProofBytes[:len(sampleProofBytes)-1])
		addInvalid("bud_proof", append(slices.Clone(sampleProofBytes), 0x00))
	}
	if sampleStateProofBytes != nil {
		addInvalid("bud_state_proof", nil)
		badVer := slices.Clone(sampleStateProofBytes)
		badVer[0] = 0x02
		addInvalid("bud_state_proof", badVer)
		addInvalid("bud_state_proof", sampleStateProofBytes[:len(sampleStateProofBytes)-1])
		addInvalid("bud_state_proof", append(slices.Clone(sampleStateProofBytes), 0x00))
		// Corrupt a byte inside the bundled AppHashData bud_hash so state proof mismatches.
		corrupt := slices.Clone(sampleStateProofBytes)
		h := sha256.Sum256(corrupt)
		corrupt[1+4+81] ^= h[0] | 1
		addInvalid("bud_state_proof", corrupt)
	}

	if multiProofBytes != nil {
		// Truncate inside a sibling hash, drop a full 32-byte sibling, and append an extra 32-byte sibling.
		addInvalid("bud_proof", multiProofBytes[:len(multiProofBytes)-1])
		addInvalid("bud_proof", multiProofBytes[:len(multiProofBytes)-32])
		addInvalid("bud_proof", append(slices.Clone(multiProofBytes), make([]byte, 32)...))
	}
	if multiStateProofBytes != nil {
		addInvalid("bud_state_proof", multiStateProofBytes[:len(multiStateProofBytes)-1])
		addInvalid("bud_state_proof", multiStateProofBytes[:len(multiStateProofBytes)-32])
		addInvalid("bud_state_proof", append(slices.Clone(multiStateProofBytes), make([]byte, 32)...))
		// Corrupt a sibling hash byte so the recomputed BUD hash mismatches AppHashData.bud_hash.
		corruptSibling := slices.Clone(multiStateProofBytes)
		corruptSibling[len(corruptSibling)-1] ^= 0x01
		addInvalid("bud_state_proof", corruptSibling)
	}

	enc := json.NewEncoder(os.Stdout)
	must(enc.Encode(out))
}
