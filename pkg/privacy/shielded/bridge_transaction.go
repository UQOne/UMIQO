package shielded

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
)

const bridgeMagic = "UMIQO_STAKE_BRIDGE_V1\x00"

func IsBridgeTransaction(tx core.Transaction) bool {
	return tx.Kind == core.TxShielded && tx.Shielded != nil && bytes.HasPrefix(tx.Shielded.Operation, []byte(bridgeMagic))
}
func EncodeBridge(o BridgeOperation) ([]byte, error) {
	if e := o.Validate(1); e != nil {
		return nil, e
	}
	var b bytes.Buffer
	b.WriteString(bridgeMagic)
	for _, v := range []any{o.Chain, o.Action, o.Structure, o.StructureID, o.TicketID, o.TicketIndex, o.ValidUntilHeight, o.MaxExecutionUnits, o.Statement} {
		if e := binary.Write(&b, binary.BigEndian, v); e != nil {
			return nil, e
		}
	}
	for _, ct := range o.Ciphertexts {
		binary.Write(&b, binary.BigEndian, uint32(len(ct)))
		b.Write(ct)
	}
	return b.Bytes(), nil
}
func DecodeBridge(raw []byte) (BridgeOperation, error) {
	var o BridgeOperation
	if len(raw) > core.MaxShieldedOperationBytes || !bytes.HasPrefix(raw, []byte(bridgeMagic)) {
		return o, errors.New("invalid bridge encoding")
	}
	r := bytes.NewReader(raw[len(bridgeMagic):])
	for _, v := range []any{&o.Chain, &o.Action, &o.Structure, &o.StructureID, &o.TicketID, &o.TicketIndex, &o.ValidUntilHeight, &o.MaxExecutionUnits, &o.Statement} {
		if e := binary.Read(r, binary.BigEndian, v); e != nil {
			return BridgeOperation{}, e
		}
	}
	for i := range o.Ciphertexts {
		var n uint32
		if e := binary.Read(r, binary.BigEndian, &n); e != nil {
			return BridgeOperation{}, e
		}
		if n == 0 || n > MaxCiphertextBytes || uint64(n) > uint64(r.Len()) {
			return BridgeOperation{}, errors.New("invalid bridge ciphertext length")
		}
		o.Ciphertexts[i] = make([]byte, n)
		if _, e := io.ReadFull(r, o.Ciphertexts[i]); e != nil {
			return BridgeOperation{}, e
		}
	}
	if r.Len() != 0 {
		return BridgeOperation{}, errors.New("trailing bridge bytes")
	}
	if e := o.Validate(1); e != nil {
		return BridgeOperation{}, e
	}
	return o, nil
}
func BridgeTransaction(o BridgeOperation, proof []byte) (core.Transaction, error) {
	raw, e := EncodeBridge(o)
	if e != nil {
		return core.Transaction{}, e
	}
	tx := core.Transaction{FormatVersion: 1, Kind: core.TxShielded, ChainContext: core.Hash(o.Chain), ValidUntilHeight: o.ValidUntilHeight, MaxExecutionUnits: o.MaxExecutionUnits, Shielded: &core.ShieldedPayload{Operation: raw, Proof: append([]byte(nil), proof...)}}
	return tx, tx.Verify()
}
func BridgeFromTransaction(tx core.Transaction) (BridgeOperation, error) {
	if !IsBridgeTransaction(tx) {
		return BridgeOperation{}, errors.New("bridge transaction required")
	}
	if e := tx.Verify(); e != nil {
		return BridgeOperation{}, e
	}
	o, e := DecodeBridge(tx.Shielded.Operation)
	if e != nil {
		return o, e
	}
	if core.Hash(o.Chain) != tx.ChainContext || o.ValidUntilHeight != tx.ValidUntilHeight || o.MaxExecutionUnits != tx.MaxExecutionUnits {
		return BridgeOperation{}, errors.New("bridge outer envelope mismatch")
	}
	return o, nil
}
