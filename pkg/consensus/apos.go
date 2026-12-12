package consensus

import (
	"encoding/binary"
	"errors"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"math"
	"sort"
)

type Validator struct {
	ID    []byte `json:"id"`
	Stake uint64 `json:"stake"`
}

type APoS struct{ validators []Validator }

func (a *APoS) Validators() []Validator {
	out := make([]Validator, len(a.validators))
	for i, v := range a.validators {
		out[i] = Validator{ID: append([]byte(nil), v.ID...), Stake: v.Stake}
	}
	return out
}

func New(validators []Validator) (*APoS, error) {
	if len(validators) == 0 {
		return nil, errors.New("at least one validator is required")
	}
	copyOf := append([]Validator(nil), validators...)
	sort.Slice(copyOf, func(i, j int) bool { return string(copyOf[i].ID) < string(copyOf[j].ID) })
	var total uint64
	for _, v := range copyOf {
		if v.Stake == 0 {
			return nil, errors.New("validator stake must be positive")
		}
		if v.Stake > math.MaxUint64-total {
			return nil, errors.New("total stake overflow")
		}
		total += v.Stake
	}
	return &APoS{validators: copyOf}, nil
}

func (a *APoS) Proposer(height uint64, previous [32]byte) Validator {
	return a.ProposerForRound(height, 0, previous)
}
func (a *APoS) ProposerForRound(height uint64, round uint32, previous [32]byte) Validator {
	var suite []byte
	for _, v := range a.validators {
		if signing.UsesSHA3(v.ID) {
			suite = v.ID
			break
		}
	}
	h := signing.DigestFor(suite)
	_, _ = h.Write(previous[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], height)
	_, _ = h.Write(b[:])
	var roundBytes [4]byte
	binary.BigEndian.PutUint32(roundBytes[:], round)
	_, _ = h.Write(roundBytes[:])
	sum := h.Sum(nil)
	var total uint64
	for _, v := range a.validators {
		total += v.Stake
	}
	pick := binary.BigEndian.Uint64(sum[:8]) % total
	for _, v := range a.validators {
		if pick < v.Stake {
			return v
		}
		pick -= v.Stake
	}
	return a.validators[0]
}
