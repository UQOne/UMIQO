package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
)

const MaxShieldedOperationBytes = 16 << 10
const MaxShieldedProofBytes = 3 << 20
const UnifiedPaymentMagic = "UMIQO_UNIFIED_PAYMENT\x00"
const UnifiedProofMagic = "UMIQO_LIGERO\x00"
const MaxLegacyProofBytes = 1024

type ShieldedPayload struct {
	Operation []byte `json:"operation"`
	Proof     []byte `json:"proof"`
}

func (tx Transaction) ClonePrivacyPayload() Transaction {
	if tx.Protocol != nil {
		p := *tx.Protocol
		tx.Protocol = &p
		if p.ValidatorSet != nil {
			tr := CloneValidatorTransition(*p.ValidatorSet)
			tx.Protocol.ValidatorSet = &tr
		}
		if p.Authorization != nil {
			a := *p.Authorization
			a.Approvals = cloneGovernanceSignatures(a.Approvals)
			a.KeyProofs = cloneGovernanceSignatures(a.KeyProofs)
			tx.Protocol.Authorization = &a
		}
		tx.Sender = append([]byte(nil), tx.Sender...)
		tx.SenderAccountID = append([]byte(nil), tx.SenderAccountID...)
		tx.Signature = append([]byte(nil), tx.Signature...)
	}
	if tx.Shielded != nil {
		tx.Shielded = &ShieldedPayload{Operation: append([]byte(nil), tx.Shielded.Operation...), Proof: append([]byte(nil), tx.Shielded.Proof...)}
	}
	return tx
}

func (tx Transaction) verifyShieldedShape() error {
	if tx.FormatVersion != 1 || tx.ChainContext == (Hash{}) || tx.ValidUntilHeight == 0 || tx.MaxExecutionUnits == 0 {
		return errors.New("invalid shielded payment context or resource window")
	}
	if len(tx.Sender) != 0 || len(tx.SenderAccountID) != 0 || len(tx.Signature) != 0 || tx.Nonce != 0 || tx.Fee != 0 || tx.ExecutionID != nil {
		return errors.New("public authentication fields forbidden in shielded payment")
	}
	if tx.Public != nil || tx.Private != nil || tx.Transfer != nil || tx.Protocol != nil || tx.Shielded == nil {
		return errors.New("invalid shielded payment payload")
	}
	unified := bytes.HasPrefix(tx.Shielded.Operation, []byte(UnifiedPaymentMagic))
	if unified != bytes.HasPrefix(tx.Shielded.Proof, []byte(UnifiedProofMagic)) || !unified && len(tx.Shielded.Proof) > MaxLegacyProofBytes {
		return errors.New("invalid proof format for payment")
	}
	if len(tx.Shielded.Operation) == 0 || len(tx.Shielded.Operation) > MaxShieldedOperationBytes || len(tx.Shielded.Proof) == 0 || len(tx.Shielded.Proof) > MaxShieldedProofBytes {
		return errors.New("shielded payment payload size exceeds limits")
	}
	return nil
}

type shieldedHashEntry struct {
	envelope, proof []byte
	digest          [sha256.Size]byte
}

var shieldedHashes struct {
	cursor atomic.Uint64
	slots  [16]atomic.Pointer[shieldedHashEntry]
}

func (tx Transaction) shieldedDigest() []byte {
	const domain = "UMIQO_PRIVACY_V1_TRANSACTION\x00"
	if tx.Shielded != nil && len(tx.Shielded.Proof) >= 64<<10 && tx.verifyShieldedShape() == nil {
		payload := *tx.Shielded
		proof := payload.Proof
		payload.Proof = proof[:0]
		stub := tx
		stub.Shielded = &payload
		envelope, err := json.Marshal(stub)
		if err == nil && bytes.HasSuffix(envelope, []byte("\"proof\":\"\"}}")) {
			for i := range shieldedHashes.slots {
				entry := shieldedHashes.slots[i].Load()
				if entry != nil && len(entry.proof) == len(proof) && bytes.Equal(entry.envelope, envelope) && bytes.Equal(entry.proof, proof) {
					return bytes.Clone(entry.digest[:])
				}
			}
			h := sha256.New()
			h.Write([]byte(domain))
			h.Write(envelope[:len(envelope)-3])
			encoder := base64.NewEncoder(base64.StdEncoding, h)
			_, _ = encoder.Write(proof)
			_ = encoder.Close()
			h.Write(envelope[len(envelope)-3:])
			out := h.Sum(nil)
			if len(proof) <= 1536<<10 {
				entry := &shieldedHashEntry{envelope: envelope, proof: bytes.Clone(proof), digest: [sha256.Size]byte(out)}
				i := shieldedHashes.cursor.Add(1) % uint64(len(shieldedHashes.slots))
				shieldedHashes.slots[i].Store(entry)
			}
			return out
		}
	}
	raw, _ := json.Marshal(tx)
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(raw)
	return h.Sum(nil)
}
