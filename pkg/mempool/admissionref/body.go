package admissionref

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
)

const SignaturePosition = 32 + signing.HybridPublicSize + 2*core.AccountIDSize + 5*8
const BodySize = SignaturePosition + signing.HybridSignatureSize

const maxBodyReferences = (64 << 20) / BodySize

func CanStoreBody(tx *core.Transaction) bool {
	return tx.Kind == core.TxTransfer && tx.FormatVersion == 4 && tx.Transfer != nil && tx.Public == nil && tx.Private == nil && tx.Shielded == nil && tx.Protocol == nil && tx.ExecutionID == nil &&
		signing.IsHybrid(tx.Sender) && len(tx.SenderAccountID) == core.AccountIDSize && len(tx.Transfer.Recipient) == core.AccountIDSize && len(tx.Signature) == signing.HybridSignatureSize
}

func appendBodyPrefix(dst []byte, tx *core.Transaction) []byte {
	dst = append(dst, tx.ChainContext[:]...)
	dst = append(dst, tx.Sender...)
	dst = append(dst, tx.SenderAccountID...)
	dst = append(dst, tx.Transfer.Recipient...)
	for _, v := range [...]uint64{tx.Nonce, tx.Fee, tx.ValidUntilHeight, tx.MaxExecutionUnits, tx.Transfer.Amount} {
		dst = binary.BigEndian.AppendUint64(dst, v)
	}
	return dst
}

func AppendBody(dst []byte, tx *core.Transaction) []byte {
	return append(appendBodyPrefix(dst, tx), tx.Signature...)
}

func DecodeBody(raw []byte) (core.Transaction, error) {
	if len(raw) != BodySize {
		return core.Transaction{}, errors.New("invalid admission body length")
	}
	tx := core.Transaction{Kind: core.TxTransfer, FormatVersion: 4}
	take := func(n int) []byte { part := raw[:n:n]; raw = raw[n:]; return part }
	copy(tx.ChainContext[:], take(32))
	tx.Sender = take(signing.HybridPublicSize)
	if !signing.IsHybrid(tx.Sender) {
		return core.Transaction{}, errors.New("invalid admitted hybrid identity")
	}
	tx.SenderAccountID = take(core.AccountIDSize)
	recipient := take(core.AccountIDSize)
	tx.Nonce = binary.BigEndian.Uint64(take(8))
	tx.Fee = binary.BigEndian.Uint64(take(8))
	tx.ValidUntilHeight = binary.BigEndian.Uint64(take(8))
	tx.MaxExecutionUnits = binary.BigEndian.Uint64(take(8))
	tx.Transfer = &core.NativeTransfer{Recipient: recipient, Amount: binary.BigEndian.Uint64(take(8))}
	tx.Signature = take(signing.HybridSignatureSize)
	return tx, nil
}

func StripBodies(block core.Block, lookup Lookup) (core.Block, []int64) {
	txs := block.Transactions
	if lookup == nil || len(txs) == 0 || len(txs) > maxBodyReferences {
		return block, nil
	}
	var offsets []int64
	if len(txs) <= maxReferences {
		offsets = lookup(txs)
	} else {
		offsets = make([]int64, 0, len(txs))
		for page := range slices.Chunk(txs, maxReferences) {
			part := lookup(page)
			if len(part) != len(page) {
				return block, nil
			}
			offsets = append(offsets, part...)
		}
	}
	if len(offsets) != len(txs) {
		return block, nil
	}
	for i := range txs {
		if offsets[i] == 0 || offsets[i] == math.MinInt64 || !CanStoreBody(&txs[i]) {
			return block, nil
		}
	}
	block.Transactions = nil
	return block, offsets
}

func RestoreBodies(block *core.Block, offsets []int64, path string) error {
	return ReadVerifiedBodies(block, offsets, path, false, nil)
}

func RestoreKeyedBodies(block *core.Block, offsets []int64, path string) error {
	return ReadVerifiedBodies(block, offsets, path, true, nil)
}

type bodyLocation struct {
	index  int
	offset int64
	size   int
	keyed  bool
}

func ReadVerifiedBodies(block *core.Block, offsets []int64, path string, keyed bool, workers *workpool.Pool) error {
	if keyed && !HasKeyedOffsets(offsets) {
		return errors.New("missing keyed admission reference")
	}
	if block.Transactions != nil || len(offsets) == 0 || len(offsets) > maxBodyReferences {
		return errors.New("invalid finalized body reference count")
	}
	order := make([]bodyLocation, len(offsets))
	for i, offset := range offsets {
		loc := bodyLocation{index: i, offset: offset, size: BodySize}
		if keyed && offset < 0 {
			loc.offset, loc.size, loc.keyed = -offset, KeyedBodySize, true
		}
		if loc.offset <= 0 || loc.offset > math.MaxInt64-int64(loc.size) {
			return errors.New("invalid admission body offset")
		}
		order[i] = loc
	}
	slices.SortFunc(order, func(a, b bodyLocation) int { return cmp.Compare(a.offset, b.offset) })
	for i := 1; i < len(order); i++ {
		if order[i].offset < order[i-1].offset+int64(order[i-1].size) {
			return errors.New("overlapping admission body references")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	keys := KeyReader{File: f}
	txs := make([]core.Transaction, len(order))
	var scratch []byte
	for len(order) > 0 {
		first := order[0].offset
		end := 1
		for end < len(order) {
			next := order[end]
			span := next.offset - first
			if span > int64(256*1024-next.size) || span > int64(2*BodySize*end) {
				break
			}
			end++
		}
		last := order[end-1]
		size := int(last.offset-first) + last.size
		scratch = slices.Grow(scratch[:0], size)[:size]
		if _, err = f.ReadAt(scratch, first); err != nil {
			return fmt.Errorf("read admission bodies: %w", err)
		}
		for _, loc := range order[:end] {
			start := int(loc.offset - first)
			raw := scratch[start : start+loc.size]
			var tx core.Transaction
			if loc.keyed {
				tx, err = keys.Decode(raw, loc.offset)
			} else {
				tx, err = DecodeBody(bytes.Clone(raw))
			}
			if err != nil {
				return err
			}
			if workers == nil {
				if err = tx.Verify(); err != nil {
					return fmt.Errorf("verify admission body %d: %w", loc.index, err)
				}
			}
			txs[loc.index] = tx
		}
		order = order[end:]
	}
	if workers != nil {
		if err := workers.Run(len(txs), func(i int) error {
			if _, err := txs[i].VerifyAndRememberID(); err != nil {
				return fmt.Errorf("verify admission body %d: %w", i, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	block.Transactions = txs
	return nil
}
