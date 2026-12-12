package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const MaxCiphertextBytes = 4096

type Operation struct {
	Unified           bool
	Disclosure        *Disclosure
	Statement         Statement
	PublicAccount     []byte
	PublicNonce       uint64
	PublicPart        uint64
	ValidUntilHeight  uint64
	MaxExecutionUnits uint64
	Ciphertexts       [2][]byte
	ShieldKey         []byte
	ShieldSignature   []byte
}

func (o Operation) clone() Operation {
	if o.Disclosure != nil {
		d := *o.Disclosure
		o.Disclosure = &d
	}
	o.PublicAccount = append([]byte(nil), o.PublicAccount...)
	o.ShieldKey = append([]byte(nil), o.ShieldKey...)
	o.ShieldSignature = append([]byte(nil), o.ShieldSignature...)
	for i := range o.Ciphertexts {
		o.Ciphertexts[i] = append([]byte(nil), o.Ciphertexts[i]...)
	}
	return o
}
func (o Operation) binding() [32]byte {
	h := sha256.New()
	if o.Unified {
		h.Write([]byte(unifiedMagic))
		if d := o.Disclosure; d != nil {
			if o.PublicPart == 0 {
				h.Write([]byte{1})
			} else {
				h.Write([]byte{2})
				var part [8]byte
				binary.BigEndian.PutUint64(part[:], o.PublicPart)
				h.Write(part[:])
			}
			h.Write(d.SenderKey[:])
			h.Write(d.SenderOwner[:])
			h.Write(d.ReceiverKey[:])
			h.Write(d.Descriptor[:])
			h.Write(d.Certificate[:])
		} else {
			h.Write([]byte{0})
		}
	} else {
		h.Write([]byte("UMIQO_PRIVACY_V1_OPERATION\x00"))
	}
	h.Write(o.Statement.Context[:])
	h.Write(o.Statement.Anchor[:])
	put64 := func(v uint64) { var raw [8]byte; binary.BigEndian.PutUint64(raw[:], v); h.Write(raw[:]) }
	blob := func(v []byte) { put64(uint64(len(v))); h.Write(v) }
	put64(o.Statement.ValueIn)
	put64(o.Statement.ValueOut)
	for _, f := range o.Statement.Nullifiers {
		h.Write(f[:])
	}
	for _, f := range o.Statement.Commitments {
		h.Write(f[:])
	}
	put64(o.PublicNonce)
	put64(o.ValidUntilHeight)
	put64(o.MaxExecutionUnits)
	blob(o.PublicAccount)
	blob(o.ShieldKey)
	for _, ciphertext := range o.Ciphertexts {
		blob(ciphertext)
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (o Operation) validateUnshieldDestination() error {
	if o.Statement.ValueOut == 0 {
		return nil
	}
	id, err := core.ParseAccountID(o.PublicAccount)
	if err != nil || id.Kind != core.AccountUser {
		return errors.New("invalid unshield destination")
	}
	return nil
}

func PrepareOperation(o Operation, w Witness) (Operation, error) {
	if err := o.validateUnshieldDestination(); err != nil {
		return Operation{}, err
	}
	o = o.clone()
	s, err := BuildStatement(o.Statement.Context, [32]byte{1}, o.Statement.Anchor, o.Statement.ValueIn, o.Statement.ValueOut, w)
	if err != nil {
		return Operation{}, err
	}
	o.Statement = s
	o.Statement, err = BuildStatement(s.Context, o.binding(), s.Anchor, s.ValueIn, s.ValueOut, w)
	return o, err
}

func (o Operation) SignShield(key signing.PrivateKey) (Operation, error) {
	if !signing.ValidKey(key) || o.Statement.ValueIn == 0 || !bytes.Equal(o.ShieldKey, signing.Public(key)) || o.Statement.Binding != o.binding() {
		return Operation{}, errors.New("invalid shield signing request")
	}
	o = o.clone()
	sig, err := signing.Sign(key, o.Statement.Binding[:])
	if err != nil {
		return Operation{}, err
	}
	o.ShieldSignature = sig
	return o, nil
}

type VerifiedOperation struct {
	direct           bool
	operation        Operation
	valid            bool
	bridge           *BridgeOperation
	bridgeActivation uint64
}

func (v VerifiedOperation) Operation() (Operation, bool) {
	return v.operation.clone(), v.valid && v.bridge == nil
}
func (v VerifiedOperation) Bridge() (BridgeOperation, uint64, bool) {
	if !v.valid || v.bridge == nil {
		return BridgeOperation{}, 0, false
	}
	return v.bridge.clone(), v.bridgeActivation, true
}

func (v *Verifier) VerifyOperation(o Operation, proof []byte, height uint64) (VerifiedOperation, error) {
	if v == nil || (o.PublicPart != 0 && (!v.direct || o.Disclosure == nil)) || v.unified != o.Unified || (!o.Unified && o.Disclosure != nil) {
		return VerifiedOperation{}, errors.New("wrong privacy circuit for this operation")
	}
	if len(o.PublicAccount) > core.AccountIDSize || len(o.ShieldKey) > signing.HybridPublicSize || len(o.ShieldSignature) > signing.HybridSignatureSize {
		return VerifiedOperation{}, errors.New("oversized privacy authorization fields")
	}
	for _, ciphertext := range o.Ciphertexts {
		if len(ciphertext) == 0 || len(ciphertext) > MaxCiphertextBytes {
			return VerifiedOperation{}, errors.New("invalid encrypted note size")
		}
	}
	o = o.clone()
	if height == 0 || o.ValidUntilHeight < height || o.MaxExecutionUnits == 0 {
		return VerifiedOperation{}, errors.New("expired or invalid privacy operation")
	}
	if o.Statement.Binding != o.binding() {
		return VerifiedOperation{}, errors.New("privacy operation binding mismatch")
	}
	if o.Statement.ValueIn != 0 {
		account, err := core.UserAccountID(o.ShieldKey)
		if err != nil || !bytes.Equal(account.Binary(), o.PublicAccount) || !signing.Verify(o.ShieldKey, o.Statement.Binding[:], o.ShieldSignature) {
			return VerifiedOperation{}, errors.New("invalid public shield authorization")
		}
	} else {
		if len(o.ShieldKey) != 0 || len(o.ShieldSignature) != 0 || (o.PublicPart == 0 && o.PublicNonce != 0) {
			return VerifiedOperation{}, errors.New("public sender fields forbidden in private spend")
		}
		if o.Statement.ValueOut == 0 {
			if len(o.PublicAccount) != 0 {
				return VerifiedOperation{}, errors.New("public account forbidden in private transfer")
			}
		} else if err := o.validateUnshieldDestination(); err != nil {
			return VerifiedOperation{}, err
		}
	}
	if o.Unified {
		if err := o.validateUnified(); err != nil {
			return VerifiedOperation{}, err
		}
	}
	if _, err := v.verifyPayment(o, proof); err != nil {
		return VerifiedOperation{}, err
	}
	return VerifiedOperation{operation: o, valid: true, direct: v.direct}, nil
}
