package core

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type transferBody struct {
	chain                            Hash
	sender                           [signing.HybridPublicSize]byte
	owner, recipient                 [AccountIDSize]byte
	nonce, fee, until, units, amount uint64
}

type checkedTransfer struct {
	encoding  *transferEncoding
	signature *verifiedTransferID
	idText    string
}

func (tx *Transaction) checkedID() (Hash, bool) {
	proof := tx.checked
	if proof == nil {
		return Hash{}, false
	}
	if proof.encoding.body.matches(tx) && bytes.Equal(tx.Signature, proof.signature.signature[:]) {
		return proof.signature.id, true
	}
	return Hash{}, false
}

func (tx *Transaction) IndexIdentity() (Hash, string) {
	if id, ok := tx.checkedID(); ok {
		return id, tx.checked.idText
	}
	id := tx.ID()
	return id, id.String()
}

func (tx *Transaction) VerifyAndRememberID() (Hash, error) {
	id, err := tx.VerifyAndID()
	if err != nil {
		return id, err
	}
	enc := tx.cachedTransferEncoding()
	if enc != nil {
		if slot := transactionSignatures.transferSlot(tx, enc.digest[:]); slot != nil {
			verified := slot.Load()
			if other, ok := verified.matches(tx, enc.digest[:]); ok && other == id {
				tx.checked = &checkedTransfer{encoding: enc, signature: verified, idText: id.String()}
			}
		}
	}
	return id, nil
}

type transferEncoding struct {
	body     transferBody
	digest   Hash
	jsonBody []byte
}

var transferEncodings [8192]atomic.Pointer[transferEncoding]

func (tx *Transaction) fixedTransferShape() bool {
	return tx.FormatVersion == 4 && tx.Kind == TxTransfer && tx.Transfer != nil &&
		tx.Public == nil && tx.Private == nil && tx.Protocol == nil && tx.ExecutionID == nil && tx.Shielded == nil &&
		len(tx.Sender) == signing.HybridPublicSize && len(tx.SenderAccountID) == AccountIDSize && len(tx.Transfer.Recipient) == AccountIDSize
}

func (b *transferBody) matches(tx *Transaction) bool {
	return tx.fixedTransferShape() && b.chain == tx.ChainContext && b.nonce == tx.Nonce && b.fee == tx.Fee &&
		b.until == tx.ValidUntilHeight && b.units == tx.MaxExecutionUnits && b.amount == tx.Transfer.Amount &&
		bytes.Equal(b.sender[:], tx.Sender) && bytes.Equal(b.owner[:], tx.SenderAccountID) &&
		bytes.Equal(b.recipient[:], tx.Transfer.Recipient)
}

func (tx *Transaction) unsignedTransfer() (transferBody, bool) {
	if !tx.fixedTransferShape() {
		return transferBody{}, false
	}
	return transferBody{chain: tx.ChainContext, sender: *(*[signing.HybridPublicSize]byte)(tx.Sender),
		owner: *(*[AccountIDSize]byte)(tx.SenderAccountID), recipient: *(*[AccountIDSize]byte)(tx.Transfer.Recipient),
		nonce: tx.Nonce, fee: tx.Fee, until: tx.ValidUntilHeight, units: tx.MaxExecutionUnits, amount: tx.Transfer.Amount}, true
}

func (b *transferBody) slot() *atomic.Pointer[transferEncoding] {
	i := binary.LittleEndian.Uint32(b.owner[1:]) + uint32(b.nonce)*2654435761
	return &transferEncodings[i%uint32(len(transferEncodings))]
}

func (tx *Transaction) CachedUnsignedTransferSize() (int, bool) {
	if cached := tx.cachedTransferEncoding(); cached != nil {
		return len(cached.jsonBody), true
	}
	return 0, false
}

func (tx *Transaction) cachedTransferEncoding() *transferEncoding {
	if tx.checked != nil && tx.checked.encoding.body.matches(tx) {
		return tx.checked.encoding
	}
	if body, ok := tx.unsignedTransfer(); ok {
		if entry := body.slot().Load(); entry != nil && entry.body == body {
			return entry
		}
	}
	return nil
}

func (tx Transaction) transferDigest(body transferBody) ([]byte, error) {
	if tx.checked != nil && tx.checked.encoding.body == body {
		digest := tx.checked.encoding.digest
		return digest[:], nil
	}
	slot := body.slot()
	if entry := slot.Load(); entry != nil && entry.body == body {
		digest := entry.digest
		return digest[:], nil
	}
	raw := body.unsignedJSON()
	digest := tx.hashUnsignedJSON(raw)
	slot.Store(&transferEncoding{body: body, digest: Hash(digest), jsonBody: raw})
	return digest, nil
}
