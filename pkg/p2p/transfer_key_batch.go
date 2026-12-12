package p2p

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const KeyReferenceMedia = "application/vnd.umiqo.transfer-batch.keyrefs.v1"
const wirePublicKeySize = mldsa65.PublicKeySize
const wireKeyOffset = 34 + 4 + signing.HybridPublicSize + 4 + core.AccountIDSize + 4*8 + 4 + core.AccountIDSize + 8 + 4 + ed25519.SignatureSize
const KeyReferenceFrameSize = wireKeyOffset + mldsa65.SignatureSize + 1

var ErrTransferKeyUnavailable = errors.New("sender key unavailable; resubmit full transfer batch")

type KeyResolver func([sha256.Size]byte, *[wirePublicKeySize]byte) bool

func referenceShape(tx *core.Transaction) bool {
	return tx.FormatVersion == 4 && tx.Kind == core.TxTransfer && tx.ExecutionID == nil &&
		signing.IsHybrid(tx.Sender) && len(tx.SenderAccountID) == core.AccountIDSize &&
		tx.Transfer != nil && len(tx.Transfer.Recipient) == core.AccountIDSize && len(tx.Signature) == signing.HybridSignatureSize
}

func ReadKeyReferencedTransferBatch(r io.Reader, keys KeyResolver) ([]core.Transaction, error) {
	if keys == nil {
		return nil, ErrTransferKeyUnavailable
	}
	return readTransferBatch(r, keys)
}

func EncodeKeyReferencedTransferBatch(frames [][]byte) ([]byte, error) {
	if len(frames) == 0 || len(frames) > MaxPublicBatchTransfers {
		return nil, errors.New("invalid key-referenced transfer count")
	}
	raw := make([]byte, 0, 4+len(frames)*(4+KeyReferenceFrameSize))
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(frames)))
	for _, frame := range frames {
		if len(frame) != KeyReferenceFrameSize+wirePublicKeySize || !isTransferFrame(frame) {
			return nil, errors.New("invalid key-referenced transfer")
		}
		r := binReader{raw: frame, ownedFrame: true}
		tx := getTransaction(&r)
		if r.finish() != nil || !referenceShape(&tx) || signing.SumFor(tx.Sender, frame[wireKeyOffset:wireKeyOffset+wirePublicKeySize]) != [32]byte(tx.Sender[33:]) {
			return nil, errors.New("invalid key-referenced transfer shape or commitment")
		}
		raw = binary.BigEndian.AppendUint32(raw, KeyReferenceFrameSize)
		raw = append(raw, frame[:wireKeyOffset]...)
		raw = append(raw, frame[wireKeyOffset+wirePublicKeySize:]...)
	}
	return raw, nil
}
