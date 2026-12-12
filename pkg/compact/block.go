package compact

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const Version = 2
const (
	Full byte = iota
	KeyReference
	PackedUnified
)

const (
	KeyStart       = ed25519.SignatureSize
	KeySize        = mldsa65.PublicKeySize
	KeyEnd         = KeyStart + KeySize
	ShortSignature = signing.HybridSignatureSize - KeySize
	Envelope       = 2*8 + 4*32 + 8 + 1 + 4 + 8 + 4 + 4
)

var ErrEncoding = errors.New("invalid compact block transaction")

type Dictionary struct {
	keys map[[signing.HybridPublicSize]byte][]byte
}

func eligible(tx *core.Transaction) bool {
	return tx.Kind == core.TxTransfer && tx.FormatVersion == 4 && signing.IsHybrid(tx.Sender) &&
		tx.ExecutionID == nil && len(tx.SenderAccountID) == core.AccountIDSize && tx.Transfer != nil &&
		len(tx.Transfer.Recipient) == core.AccountIDSize
}

func (d *Dictionary) Commit(tx *core.Transaction, tag byte) {
	if tag != Full || !eligible(tx) || len(tx.Signature) != signing.HybridSignatureSize {
		return
	}
	if d.keys == nil {
		d.keys = make(map[[signing.HybridPublicSize]byte][]byte)
	}
	d.keys[[signing.HybridPublicSize]byte(tx.Sender)] = tx.Signature[KeyStart:KeyEnd]
}

func (d *Dictionary) Restore(tx *core.Transaction) error {
	if !eligible(tx) || len(tx.Signature) != ShortSignature {
		return ErrEncoding
	}
	key := d.keys[[signing.HybridPublicSize]byte(tx.Sender)]
	if key == nil {
		return ErrEncoding
	}
	sig := make([]byte, signing.HybridSignatureSize)
	copy(sig, tx.Signature[:KeyStart])
	copy(sig[KeyStart:], key)
	copy(sig[KeyEnd:], tx.Signature[KeyStart:])
	tx.Signature = sig
	return nil
}

func (d *Dictionary) Measure(tx *core.Transaction) (int, byte, error) {
	if (tx.Transfer != nil) != (tx.Kind == core.TxTransfer) || (tx.Public != nil) != (tx.Kind == core.TxPublic) ||
		(tx.Private != nil) != (tx.Kind == core.TxPrivate) || (tx.Protocol != nil) != (tx.Kind == core.TxProtocol) ||
		(tx.Shielded != nil) != (tx.Kind == core.TxShielded) {
		return 0, 0, ErrEncoding
	}
	const common = 1 + 1 + 32 + 1 + 4 + 4 + 4*8 + 4 + 1
	n := common + len(tx.Sender) + len(tx.SenderAccountID) + len(tx.Signature)
	if tx.ExecutionID != nil {
		n += 32
	}
	switch tx.Kind {
	case core.TxTransfer:
		n += 4 + len(tx.Transfer.Recipient) + 8
		if eligible(tx) && len(tx.Signature) == signing.HybridSignatureSize {
			if key := d.keys[[signing.HybridPublicSize]byte(tx.Sender)]; key != nil {
				if !bytes.Equal(key, tx.Signature[KeyStart:KeyEnd]) {
					return 0, 0, ErrEncoding
				}
				return n - KeySize, KeyReference, nil
			}
		}
	case core.TxShielded:
		p := tx.Shielded
		n += 8 + len(p.Operation) + len(p.Proof)
		if bytes.HasPrefix(p.Proof, []byte(core.UnifiedProofMagic)) {
			if _, err := proofStart(p.Proof, 0); err != nil {
				return 0, 0, err
			}
			return n - ProofSavings, PackedUnified, nil
		}
	case core.TxPublic:
		n += 12 + len(tx.Public.Contract) + len(tx.Public.Method) + 8*len(tx.Public.Args)
	case core.TxPrivate:
		if len(tx.Private.Nullifiers) != 0 {
			return 0, 0, core.ErrLegacyNullifiers
		}
		n += 12 + 32 + len(tx.Private.Ciphertext) + len(tx.Private.Proof)
	case core.TxProtocol:
		raw, err := json.Marshal(tx.Protocol)
		if err != nil || len(raw) > 2<<20 {
			return 0, 0, ErrEncoding
		}
		n += 4 + len(raw)
	default:
		return 0, 0, ErrEncoding
	}
	return n, Full, nil
}

func BlockSize(b core.Block) (int, error) {
	if b.Header.CapacityVersion != Version {
		return 0, ErrEncoding
	}
	n := Envelope + len(b.Header.Proposer) + len(b.Signature)
	var d Dictionary
	for i := range b.Transactions {
		tx := &b.Transactions[i]
		size, tag, err := d.Measure(tx)
		if err != nil {
			return 0, err
		}
		n += size
		d.Commit(tx, tag)
	}
	return n, nil
}
