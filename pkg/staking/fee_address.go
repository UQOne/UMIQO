package staking

import (
	"encoding/binary"
	"errors"
	"math"

	"github.com/UQOne/UMIQO/pkg/core"
)

func (s Structure) DepositFeeRecipient() core.AccountID {
	if s.FeeAddress == (core.AccountID{}) {
		return s.Owner
	}
	return s.FeeAddress
}

func FeeAddressArgs(first int64, recipient core.AccountID) ([]int64, error) {
	if recipient.Kind != core.AccountUser || recipient.Validate() != nil {
		return nil, errors.New("invalid staking fee recipient")
	}
	args := make([]int64, 9)
	args[0] = first
	for i := range 8 {
		args[i+1] = int64(binary.BigEndian.Uint32(recipient.Value[i*4:]))
	}
	return args, nil
}

func DecodeFeeAddress(words []int64) (core.AccountID, error) {
	var id core.AccountID
	if len(words) != 8 {
		return id, errors.New("staking fee address requires eight words")
	}
	id.Kind = core.AccountUser
	for i, v := range words {
		if v < 0 || v > math.MaxUint32 {
			return core.AccountID{}, errors.New("invalid staking fee address word")
		}
		binary.BigEndian.PutUint32(id.Value[i*4:], uint32(v))
	}
	return id, id.Validate()
}
