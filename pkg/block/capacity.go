package block

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
)

const (
	DefaultMaxBlockBytes          = 4 << 20
	DefaultMaxBlockExecutionUnits = uint64(2_000_000)
	BlockEnvelopeReserveBytes     = 2 << 10
	NativeTransferExecutionUnits  = uint64(100)
	PrivateEnvelopeBaseUnits      = uint64(500)
	ProtocolTransitionBaseUnits   = uint64(1_000)
	ShieldedExecutionUnits        = uint64(100_000)
)

var ErrBlockCapacity = errors.New("block capacity exceeded")

type Limits struct {
	MaxBytes          int    `json:"max_block_bytes"`
	MaxExecutionUnits uint64 `json:"max_block_eu"`
}

func DefaultLimits() Limits {
	return Limits{MaxBytes: DefaultMaxBlockBytes, MaxExecutionUnits: DefaultMaxBlockExecutionUnits}
}

func (limits Limits) validate() error {
	if limits.MaxBytes <= BlockEnvelopeReserveBytes {
		return fmt.Errorf("max block bytes must exceed %d", BlockEnvelopeReserveBytes)
	}
	if limits.MaxExecutionUnits == 0 {
		return errors.New("max block execution units must be positive")
	}
	return nil
}

func omittedSignatureBytes(tx *core.Transaction) int {
	if len(tx.Signature) == 0 {
		return 0
	}
	n := len(`,"signature":""`) + base64.StdEncoding.EncodedLen(len(tx.Signature))
	tx.Signature = nil
	return n
}
func transactionBytes(tx core.Transaction) (int, error) {
	sigBytes := omittedSignatureBytes(&tx)
	if n, ok := tx.CachedUnsignedTransferSize(); ok {
		return n + sigBytes + 1, nil
	}
	payloadBytes := 0
	if tx.Shielded != nil {
		payload := *tx.Shielded
		payloadBytes = base64.StdEncoding.EncodedLen(len(payload.Proof)) + base64.StdEncoding.EncodedLen(len(payload.Operation))
		payload.Proof = payload.Proof[:0]
		payload.Operation = payload.Operation[:0]
		tx.Shielded = &payload
	}
	raw, err := json.Marshal(tx)
	return len(raw) + sigBytes + payloadBytes + 1, err
}

func (e *Engine) transactionExecutionUnits(tx core.Transaction) uint64 {
	switch tx.Kind {
	case core.TxShielded:
		return ShieldedExecutionUnits
	case core.TxTransfer:
		if tx.Transfer != nil {
			return core.TransferUnits(tx.Transfer.Recipient)
		}
		return NativeTransferExecutionUnits
	case core.TxPrivate:
		if tx.Private == nil {
			return math.MaxUint64
		}
		units := PrivateEnvelopeBaseUnits + uint64(len(tx.Private.Ciphertext)) + uint64(len(tx.Private.Proof))
		if units < PrivateEnvelopeBaseUnits {
			return math.MaxUint64
		}
		return units
	case core.TxPublic:
		if tx.IsAccountEnrollment() {
			return core.AccountEnrollmentUnits
		}
		if tx.Public != nil && tx.Public.Contract == staking.Factory {
			return staking.CreateExecutionUnits
		}
		return e.vm.ExecutionUnitLimit
	case core.TxProtocol:
		if e.governance != nil {
			return 100_000
		}
		return ProtocolTransitionBaseUnits
	default:
		return math.MaxUint64
	}
}

func (e *Engine) blockExecutionUnits(txs []core.Transaction) (uint64, error) {
	var total uint64
	for _, tx := range txs {
		units := tx.MaxExecutionUnits
		if units > math.MaxUint64-total {
			return 0, fmt.Errorf("%w: execution unit overflow", ErrBlockCapacity)
		}
		total += units
	}
	return total, nil
}

func (e *Engine) SelectByCapacity(txs []core.Transaction, maxTransactions int) (included, deferred []core.Transaction, bytes int, units uint64, err error) {
	included, deferred, bytes, units, _, err = e.SelectByCapacityDetailed(txs, maxTransactions)
	return
}

type CapacitySelectionStats struct {
	DeferredByBytes int
	DeferredByEU    int
	DeferredByCount int
}

func (e *Engine) SelectByCapacityDetailed(txs []core.Transaction, maxTransactions int) (included, deferred []core.Transaction, bytes int, units uint64, stats CapacitySelectionStats, err error) {
	return e.SelectByCapacityAt(0, txs, maxTransactions)
}

func (e *Engine) SelectByCapacityAt(height uint64, txs []core.Transaction, maxTransactions int) (included, deferred []core.Transaction, bytes int, units uint64, stats CapacitySelectionStats, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if height == 0 {
		height = e.store.Height() + 1
	}
	binary := e.upgrades.capacityVersion(height) == compact.Version
	var dict compact.Dictionary
	bytes = BlockEnvelopeReserveBytes
	if e.state.SignatureMode() != state.ClassicalSignatures {
		bytes += 4 * ((signing.HybridSignatureSize + 2) / 3)
	}
	if binary {
		bytes = compact.Envelope + ed25519.PublicKeySize + ed25519.SignatureSize
		if e.state.SignatureMode() != state.ClassicalSignatures {
			bytes = compact.Envelope + signing.HybridPublicSize + signing.HybridSignatureSize
		}
	}
	blockedSenders := map[string]string{}
	for _, tx := range txs {
		if maxTransactions > 0 && len(included) >= maxTransactions {
			deferred = append(deferred, tx)
			stats.DeferredByCount++
			continue
		}
		if reason, blocked := blockedSenders[string(tx.SenderAccountID)]; blocked {
			deferred = append(deferred, tx)
			if reason == "bytes" {
				stats.DeferredByBytes++
			} else {
				stats.DeferredByEU++
			}
			continue
		}
		var txBytes int
		var tag byte
		var sizeErr error
		if binary {
			txBytes, tag, sizeErr = dict.Measure(&tx)
		} else {
			txBytes, sizeErr = transactionBytes(tx)
		}
		if sizeErr != nil {
			return nil, nil, 0, 0, stats, sizeErr
		}
		txUnits := tx.MaxExecutionUnits
		if txBytes > e.limits.MaxBytes-bytes {
			blockedSenders[string(tx.SenderAccountID)] = "bytes"
			stats.DeferredByBytes++
			deferred = append(deferred, tx)
			continue
		}
		if txUnits > e.limits.MaxExecutionUnits-units {
			blockedSenders[string(tx.SenderAccountID)] = "eu"
			stats.DeferredByEU++
			deferred = append(deferred, tx)
			continue
		}
		if included == nil {
			count := min(len(txs), 4096)
			if maxTransactions > 0 {
				count = min(count, maxTransactions)
			}
			included = make([]core.Transaction, 0, count)
		}
		if binary {
			dict.Commit(&tx, tag)
		}
		included = append(included, tx)
		bytes += txBytes
		units += txUnits
	}
	return included, deferred, bytes, units, stats, nil
}

func legacyBlockSize(block core.Block) (int, error) {
	txs := block.Transactions
	block.Transactions = txs[:0]
	raw, err := json.Marshal(block)
	if err != nil {
		return 0, err
	}
	size := len(raw)
	if len(txs) > 0 {
		size--
	}
	for i := range txs {
		n, err := transactionBytes(txs[i])
		if err != nil {
			return 0, err
		}
		size += n
	}
	return size, nil
}

func (e *Engine) checkReplayCapacity(b core.Block, height uint64) error {
	if b.Header.Height != height {
		return errors.New("block height mismatch during recovery")
	}
	if b.Header.CapacityVersion > 1 || e.upgrades.capacityVersion(height) == compact.Version {
		return e.validateBlockCapacityLocked(b)
	}
	return nil
}

func (e *Engine) validateBlockCapacityLocked(block core.Block) error {
	version := block.Header.CapacityVersion
	want := e.upgrades.capacityVersion(block.Header.Height)
	if version != want && !(want == 1 && version == 0) {
		return fmt.Errorf("%w: capacity version %d at height %d, expected %d", ErrBlockCapacity, version, block.Header.Height, want)
	}
	var size int
	var err error
	if version == compact.Version {
		size, err = compact.BlockSize(block)
	} else {
		size, err = legacyBlockSize(block)
	}
	if err != nil {
		return err
	}
	txs := block.Transactions
	if size > e.limits.MaxBytes {
		return fmt.Errorf("%w: bytes=%d max=%d", ErrBlockCapacity, size, e.limits.MaxBytes)
	}
	units, err := e.blockExecutionUnits(txs)
	if err != nil {
		return err
	}
	if units > e.limits.MaxExecutionUnits {
		return fmt.Errorf("%w: execution_units=%d max=%d", ErrBlockCapacity, units, e.limits.MaxExecutionUnits)
	}
	return nil
}
