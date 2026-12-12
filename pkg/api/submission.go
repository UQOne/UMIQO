package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/UQOne/UMIQO/pkg/core"
)

type emptyNullifiers struct{}

func (*emptyNullifiers) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) || (len(b) >= 2 && b[0] == '[' && b[len(b)-1] == ']' && len(bytes.TrimSpace(b[1:len(b)-1])) == 0) {
		return nil
	}
	return core.ErrLegacyNullifiers
}

type submission struct{ tx *core.Transaction }

func (s *submission) UnmarshalJSON(raw []byte) error {
	v := struct {
		*core.Transaction
		Private *struct {
			core.PrivateEnvelope
			Nullifiers emptyNullifiers `json:"nullifiers"`
		} `json:"private"`
	}{Transaction: s.tx}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if v.Private != nil {
		s.tx.Private = &v.Private.PrivateEnvelope
	}
	return nil
}

var errTransactionCount = errors.New("transaction batch exceeds 100000 entries")

type messageSubmissions []core.Transaction

func (batch *messageSubmissions) decode(dec *json.Decoder) error {
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return errors.New("expected transaction array")
	}
	for dec.More() {
		if len(*batch) >= 100000 {
			return errTransactionCount
		}
		var tx core.Transaction
		if err := dec.Decode(&submission{&tx}); err != nil {
			return err
		}
		*batch = append(*batch, tx)
	}
	_, err := dec.Token()
	return err
}
