package shielded

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const operationMagic = "UMIQO_PRIVACY_V1\x00"

func EncodeOperation(o Operation) ([]byte, error) {
	if o.PublicPart != 0 && (!o.Unified || o.Disclosure == nil) {
		return nil, errors.New("native contribution without disclosure")
	}
	if err := o.Statement.Validate(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if o.Unified {
		out.WriteString(unifiedMagic)
	} else {
		if o.Disclosure != nil {
			return nil, errors.New("legacy operation cannot disclose")
		}
		out.WriteString(operationMagic)
	}
	if err := binary.Write(&out, binary.BigEndian, o.Statement); err != nil {
		return nil, err
	}
	for _, value := range []uint64{o.PublicNonce, o.ValidUntilHeight, o.MaxExecutionUnits} {
		if err := binary.Write(&out, binary.BigEndian, value); err != nil {
			return nil, err
		}
	}
	for i, value := range [][]byte{o.PublicAccount, o.ShieldKey, o.ShieldSignature, o.Ciphertexts[0], o.Ciphertexts[1]} {
		limits := [...]int{core.AccountIDSize, signing.HybridPublicSize, signing.HybridSignatureSize, MaxCiphertextBytes, MaxCiphertextBytes}
		if len(value) > limits[i] {
			return nil, errors.New("oversized privacy field")
		}
		if err := binary.Write(&out, binary.BigEndian, uint32(len(value))); err != nil {
			return nil, err
		}
		out.Write(value)
	}
	if o.Unified {
		if err := o.writeDisclosure(&out); err != nil {
			return nil, err
		}
	}
	if out.Len() > core.MaxShieldedOperationBytes {
		return nil, errors.New("oversized privacy operation")
	}
	return out.Bytes(), nil
}

func DecodeOperation(raw []byte) (Operation, error) {
	var o Operation
	magic := operationMagic
	if bytes.HasPrefix(raw, []byte(unifiedMagic)) {
		o.Unified = true
		magic = unifiedMagic
	}
	if len(raw) > core.MaxShieldedOperationBytes || !bytes.HasPrefix(raw, []byte(magic)) {
		return o, errors.New("invalid privacy operation encoding")
	}
	r := bytes.NewReader(raw[len(magic):])
	if err := binary.Read(r, binary.BigEndian, &o.Statement); err != nil {
		return Operation{}, err
	}
	for _, value := range []*uint64{&o.PublicNonce, &o.ValidUntilHeight, &o.MaxExecutionUnits} {
		if err := binary.Read(r, binary.BigEndian, value); err != nil {
			return Operation{}, err
		}
	}
	for i, target := range []*[]byte{&o.PublicAccount, &o.ShieldKey, &o.ShieldSignature, &o.Ciphertexts[0], &o.Ciphertexts[1]} {
		limits := [...]uint32{core.AccountIDSize, signing.HybridPublicSize, signing.HybridSignatureSize, MaxCiphertextBytes, MaxCiphertextBytes}
		var size uint32
		if err := binary.Read(r, binary.BigEndian, &size); err != nil {
			return Operation{}, err
		}
		if size > limits[i] || uint64(size) > uint64(r.Len()) {
			return Operation{}, errors.New("invalid privacy field size")
		}
		*target = make([]byte, size)
		if _, err := io.ReadFull(r, *target); err != nil {
			return Operation{}, err
		}
	}
	if o.Unified {
		if err := o.readDisclosure(r); err != nil {
			return Operation{}, err
		}
	}
	if r.Len() != 0 {
		return Operation{}, errors.New("trailing privacy operation bytes")
	}
	if o.PublicPart != 0 && (!o.Unified || o.Disclosure == nil) {
		return Operation{}, errors.New("native contribution without disclosure")
	}
	if err := o.Statement.Validate(); err != nil {
		return Operation{}, err
	}
	return o, nil
}

func Transaction(o Operation, proof []byte) (core.Transaction, error) {
	raw, err := EncodeOperation(o)
	if err != nil {
		return core.Transaction{}, err
	}
	tx := core.Transaction{FormatVersion: 1, Kind: core.TxShielded, ChainContext: core.Hash(o.Statement.Context), ValidUntilHeight: o.ValidUntilHeight, MaxExecutionUnits: o.MaxExecutionUnits, Shielded: &core.ShieldedPayload{Operation: raw, Proof: append([]byte(nil), proof...)}}
	return tx, tx.Verify()
}

func OperationFromTransaction(tx core.Transaction) (Operation, error) {
	if tx.Kind != core.TxShielded {
		return Operation{}, errors.New("privacy transaction required")
	}
	if err := tx.Verify(); err != nil {
		return Operation{}, err
	}
	o, err := DecodeOperation(tx.Shielded.Operation)
	if err != nil {
		return Operation{}, err
	}
	if core.Hash(o.Statement.Context) != tx.ChainContext || o.ValidUntilHeight != tx.ValidUntilHeight || o.MaxExecutionUnits != tx.MaxExecutionUnits {
		return Operation{}, errors.New("privacy outer/inner context mismatch")
	}
	return o, nil
}

func (v *Verifier) VerifyTransaction(tx core.Transaction, height uint64) (VerifiedOperation, error) {
	if v == nil {
		return VerifiedOperation{}, errors.New("verification unavailable")
	}
	if IsBridgeTransaction(tx) {
		if v.unified || v.bridge == nil {
			return VerifiedOperation{}, errors.New("staking bridge unavailable for this profile")
		}
		o, err := BridgeFromTransaction(tx)
		if err != nil {
			return VerifiedOperation{}, err
		}
		return v.bridge.Verify(o, tx.Shielded.Proof, height)
	}
	o, err := OperationFromTransaction(tx)
	if err != nil {
		return VerifiedOperation{}, err
	}
	return v.VerifyOperation(o, tx.Shielded.Proof, height)
}
