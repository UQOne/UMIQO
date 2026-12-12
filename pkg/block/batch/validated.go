package batch

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

type Validated struct {
	payload        string
	hash           core.Hash
	header         Header
	body           string
	ids            []core.Hash
	txChainMatches bool
	preparation    PreparationMetrics
}

type PreparationMetrics struct {
	WorkerWallNS    uint64 `json:"worker_wall_ns"`
	TxEncodeTaskNS  uint64 `json:"tx_encode_task_ns"`
	TxDecodeTaskNS  uint64 `json:"tx_decode_task_ns"`
	TxIDTaskNS      uint64 `json:"tx_id_task_ns"`
	TxVerifyTaskNS  uint64 `json:"tx_verify_task_ns"`
	RootMergeNS     uint64 `json:"root_merge_ns"`
	BodyHashNS      uint64 `json:"body_hash_ns"`
	WireFrameHashNS uint64 `json:"wire_frame_hash_ns"`
	WireEncodeNS    uint64 `json:"wire_encode_ns"`
	WireHashNS      uint64 `json:"wire_hash_ns"`
	OwnedCopyNS     uint64 `json:"owned_copy_ns"`
	OtherNS         uint64 `json:"other_ns"`
}

func (v Validated) PreparationMetrics() PreparationMetrics { return v.preparation }

func ValidateOwned(value Batch, chain core.Hash, epoch, slot uint64) (Validated, error) {
	return ValidateOwnedWithPool(value, chain, epoch, slot, nil)
}

func ValidateOwnedWithPool(value Batch, chain core.Hash, epoch, slot uint64, pool *workpool.Pool) (Validated, error) {
	return prepareOwned(value, chain, epoch, slot, pool, false)
}

func BuildOwnedWithPool(chain core.Hash, epoch, slot, sequence uint64, author []byte, txs []core.Transaction, pool *workpool.Pool) (Validated, error) {
	value := Batch{Header: Header{Version: Version, ChainContext: chain, Epoch: epoch, DataSlot: slot, Sequence: sequence, AuthorValidatorID: author}, Transactions: txs}
	return prepareOwned(value, chain, epoch, slot, pool, true)
}

func prepareOwned(value Batch, chain core.Hash, epoch, slot uint64, pool *workpool.Pool, build bool) (Validated, error) {
	started := time.Now()
	metrics := PreparationMetrics{}
	h := value.Header
	if h.Version != Version || h.ChainContext != chain {
		return Validated{}, errors.New("batch version or chain context mismatch")
	}
	if h.Epoch != epoch || h.DataSlot != slot {
		return Validated{}, errors.New("batch epoch or data slot mismatch")
	}
	if !signing.ValidAuthority(h.AuthorValidatorID) || len(value.Transactions) == 0 || len(value.Transactions) > MaxBatchTransactions {
		return Validated{}, errors.New("invalid batch author or transaction count")
	}
	h.AuthorValidatorID = append([]byte(nil), h.AuthorValidatorID...)
	type artifact struct {
		raw       []byte
		id        core.Hash
		eu        uint64
		verifyErr error
		chain     core.Hash
		encodeNS  uint64
		decodeNS  uint64
		idNS      uint64
		verifyNS  uint64
	}
	artifacts := make([]artifact, len(value.Transactions))
	stage := time.Now()
	if err := pool.Run(len(artifacts), func(i int) error {
		if value.Transactions[i].Kind == core.TxShielded {
			return errors.New("privacy/v1 requires chain-configured proof validation; certified batches not enabled")
		}
		taskStage := time.Now()
		raw, err := p2p.EncodeBinaryTransaction(value.Transactions[i])
		encodeNS := uint64(time.Since(taskStage))
		if err != nil {
			return err
		}
		taskStage = time.Now()
		tx, err := p2p.DecodeBinaryTransaction(raw)
		decodeNS := uint64(time.Since(taskStage))
		if err != nil {
			return err
		}
		taskStage = time.Now()
		id, verifyErr := tx.VerifyAndID()
		verifyNS := uint64(time.Since(taskStage))
		var idNS uint64
		if verifyErr != nil {
			taskStage = time.Now()
			id = tx.ID()
			idNS = uint64(time.Since(taskStage))
		}
		artifacts[i] = artifact{raw: raw, id: id, eu: tx.MaxExecutionUnits, verifyErr: verifyErr, chain: tx.ChainContext, encodeNS: encodeNS, decodeNS: decodeNS, idNS: idNS, verifyNS: verifyNS}
		return nil
	}); err != nil {
		return Validated{}, err
	}
	metrics.WorkerWallNS = uint64(time.Since(stage))
	stage = time.Now()
	w := newWriter()
	root := sha256.New()
	ids := make([]core.Hash, len(artifacts))
	var eu uint64
	chainMatches := true
	for i, a := range artifacts {
		metrics.TxEncodeTaskNS += a.encodeNS
		metrics.TxDecodeTaskNS += a.decodeNS
		metrics.TxIDTaskNS += a.idNS
		metrics.TxVerifyTaskNS += a.verifyNS
		chainMatches = chainMatches && a.chain == chain
		if a.eu > MaxBatchExecutionUnits-eu || w.Len()+4+len(a.raw) > MaxBatchBytes {
			return Validated{}, errors.New("batch totals or limits mismatch")
		}
		w.blob(a.raw)
		root.Write(a.id[:])
		ids[i] = a.id
		eu += a.eu
	}
	body, err := w.done()
	if err != nil {
		return Validated{}, err
	}
	var txRoot core.Hash
	copy(txRoot[:], root.Sum(nil))
	metrics.RootMergeNS = uint64(time.Since(stage))
	stage = time.Now()
	bodyHash := hashDomain("UMIQO_BATCH_BODY_V1", body)
	metrics.BodyHashNS = uint64(time.Since(stage))
	if build {
		h.TransactionCount, h.EncodedBytes, h.ReservedExecutionUnits = uint32(len(ids)), uint32(len(body)), eu
		h.TransactionsRoot, h.BodyHash = txRoot, bodyHash
	} else {
		if h.TransactionCount != uint32(len(ids)) || h.EncodedBytes != uint32(len(body)) || h.ReservedExecutionUnits != eu {
			return Validated{}, errors.New("batch totals or limits mismatch")
		}
		if h.TransactionsRoot != txRoot || h.BodyHash != bodyHash {
			return Validated{}, errors.New("batch body hash or transactions root mismatch")
		}
	}
	seen := make(map[core.Hash]bool, len(ids))
	for _, a := range artifacts {
		if a.verifyErr != nil {
			return Validated{}, fmt.Errorf("invalid transaction: %w", a.verifyErr)
		}
		if seen[a.id] {
			return Validated{}, errors.New("duplicate transaction in batch")
		}
		seen[a.id] = true
	}
	stage = time.Now()
	raw, err := encodeHeaderBody(h, body)
	if err != nil {
		return Validated{}, err
	}
	metrics.WireEncodeNS = uint64(time.Since(stage))
	innerStage := time.Now()
	wireHash := hashDomain("UMIQO_BATCH_V1", raw)
	metrics.WireHashNS = uint64(time.Since(innerStage))
	innerStage = time.Now()
	valueOwned := Validated{payload: string(raw), hash: wireHash, header: h, body: string(body), ids: ids, txChainMatches: chainMatches}
	metrics.OwnedCopyNS = uint64(time.Since(innerStage))
	metrics.WireFrameHashNS = uint64(time.Since(stage))
	metrics.OtherNS = uint64(time.Since(started)) - metrics.WorkerWallNS - metrics.RootMergeNS - metrics.BodyHashNS - metrics.WireFrameHashNS
	valueOwned.preparation = metrics
	return valueOwned, nil
}

func encodeHeaderBody(h Header, body []byte) ([]byte, error) {
	w := newWriter()
	w.u8(h.Version)
	w.hash(h.ChainContext)
	w.u64(h.Epoch)
	w.u64(h.DataSlot)
	w.blob(h.AuthorValidatorID)
	w.u64(h.Sequence)
	w.u32(h.TransactionCount)
	w.u32(h.EncodedBytes)
	w.u64(h.ReservedExecutionUnits)
	w.hash(h.TransactionsRoot)
	w.hash(h.BodyHash)
	w.raw(body)
	return w.done()
}

func (v Validated) Hash() core.Hash { return v.hash }
func (v Validated) TransactionsMatchChain(chain core.Hash) bool {
	return v.Initialized() && v.header.ChainContext == chain && v.txChainMatches
}
func (v Validated) MemoryBytes() int {
	return len(v.payload) + len(v.body) + 32*len(v.ids) + len(v.header.AuthorValidatorID)
}
func (v Validated) Initialized() bool { return v.payload != "" }
func (v Validated) Header() Header {
	h := v.header
	h.AuthorValidatorID = append([]byte(nil), h.AuthorValidatorID...)
	return h
}
func (v Validated) TransactionIDs() []core.Hash { return append([]core.Hash(nil), v.ids...) }

func (v Validated) Body() []byte                                     { return []byte(v.body) }
func (v Validated) AppendBodyTo(dst []byte) []byte                   { return append(dst, v.body...) }
func (v Validated) AppendTransactionIDs(dst []core.Hash) []core.Hash { return append(dst, v.ids...) }

func NewValidatedAck(v Validated, key signing.PrivateKey) (AvailabilityAck, error) {
	if !v.Initialized() || !signing.ValidKey(key) {
		return AvailabilityAck{}, errors.New("invalid validated batch or validator key")
	}
	h := v.header
	a := AvailabilityAck{ChainContext: h.ChainContext, Epoch: h.Epoch, DataSlot: h.DataSlot, BatchHash: v.hash, TransactionsRoot: h.TransactionsRoot, TransactionCount: h.TransactionCount, EncodedBytes: h.EncodedBytes, ReservedExecutionUnits: h.ReservedExecutionUnits, ValidatorID: append([]byte(nil), signing.Public(key)...)}
	d := ackDigest(a)
	sig, err := signing.Sign(key, d[:])
	if err != nil {
		return AvailabilityAck{}, err
	}
	a.Signature = sig
	return a, nil
}

func (v Validated) Payload() ([]byte, core.Hash, error) {
	if v.payload == "" {
		return nil, core.Hash{}, errors.New("uninitialized validated batch")
	}
	return []byte(v.payload), v.hash, nil
}

func (v Validated) Batch() (Batch, error) {
	raw, _, err := v.Payload()
	if err != nil {
		return Batch{}, err
	}
	return Decode(raw)
}
