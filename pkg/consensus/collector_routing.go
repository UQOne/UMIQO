package consensus

import (
	"encoding/binary"
	"errors"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
)

type CollectorSelection struct {
	Primary ValidatorRecord   `json:"primary"`
	Backups []ValidatorRecord `json:"backups"`
}

func SelectCollectors(committee []ValidatorRecord, networkID string, epoch, height uint64, round uint32, phase MessageType) (CollectorSelection, error) {
	active := make([]ValidatorRecord, 0, len(committee))
	for _, validator := range committee {
		if validator.Active && validator.Stake > 0 {
			active = append(active, validator)
		}
	}
	if len(active) == 0 {
		return CollectorSelection{}, errors.New("collector selection has no active validators")
	}
	type ranked struct {
		validator ValidatorRecord
		rank      core.Hash
	}
	rankedValidators := make([]ranked, 0, len(active))
	for _, validator := range active {
		h := signing.DigestFor(committeeSuite(committee))
		_, _ = h.Write([]byte("umiqo-vote-collector-v1"))
		writeCollectorField(h, []byte(networkID))
		var number [8]byte
		binary.BigEndian.PutUint64(number[:], epoch)
		_, _ = h.Write(number[:])
		binary.BigEndian.PutUint64(number[:], height)
		_, _ = h.Write(number[:])
		var roundBytes [4]byte
		binary.BigEndian.PutUint32(roundBytes[:], round)
		_, _ = h.Write(roundBytes[:])
		writeCollectorField(h, []byte(phase))
		writeCollectorField(h, validator.ID)
		var rank core.Hash
		copy(rank[:], h.Sum(nil))
		rankedValidators = append(rankedValidators, ranked{validator: validator, rank: rank})
	}
	sort.Slice(rankedValidators, func(i, j int) bool {
		if rankedValidators[i].rank != rankedValidators[j].rank {
			return rankedValidators[i].rank.String() < rankedValidators[j].rank.String()
		}
		return string(rankedValidators[i].validator.ID) < string(rankedValidators[j].validator.ID)
	})
	selection := CollectorSelection{Primary: rankedValidators[0].validator}
	for i := 1; i < len(rankedValidators) && i <= 2; i++ {
		selection.Backups = append(selection.Backups, rankedValidators[i].validator)
	}
	return selection, nil
}

func writeCollectorField(h interface{ Write([]byte) (int, error) }, raw []byte) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(raw)
}

func CanonicalValidatorSet(committee []ValidatorRecord) []ValidatorRecord {
	active := make([]ValidatorRecord, 0, len(committee))
	for _, validator := range committee {
		if validator.Active && validator.Stake > 0 {
			active = append(active, validator)
		}
	}
	sort.Slice(active, func(i, j int) bool { return string(active[i].ID) < string(active[j].ID) })
	return active
}

func committeeSuite(committee []ValidatorRecord) []byte {
	for _, v := range committee {
		if v.Active && v.Stake > 0 && signing.UsesSHA3(v.ID) {
			return v.ID
		}
	}
	return nil
}
func ValidatorSetHash(committee []ValidatorRecord) core.Hash {
	h := signing.DigestFor(committeeSuite(committee))
	_, _ = h.Write([]byte("umiqo-validator-set-v1"))
	for _, validator := range CanonicalValidatorSet(committee) {
		writeCollectorField(h, validator.ID)
		var stake [8]byte
		binary.BigEndian.PutUint64(stake[:], validator.Stake)
		_, _ = h.Write(stake[:])
	}
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

func SignerBitmap(committee []ValidatorRecord, votes []Message) []byte {
	active := CanonicalValidatorSet(committee)
	bitmap := make([]byte, (len(active)+7)/8)
	signed := make(map[string]bool, len(votes))
	for _, vote := range votes {
		signed[string(vote.ValidatorID)] = true
	}
	for index, validator := range active {
		if signed[string(validator.ID)] {
			bitmap[index/8] |= byte(1 << uint(index%8))
		}
	}
	return bitmap
}
