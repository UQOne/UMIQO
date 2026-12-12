package state

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/staking"
)

type structureFees struct {
	left, right *structureFees
	hash        core.Hash
}

func (n *structureFees) digest() core.Hash {
	if n == nil {
		return core.Hash{}
	}
	return n.hash
}

func (n *structureFees) update(index uint64, address core.AccountID, bits uint) *structureFees {
	if bits == 0 {
		if address == (core.AccountID{}) {
			return nil
		}
		leaf := binary.BigEndian.AppendUint64([]byte("UMIQO_STAKING_FEE_LEAF\x00"), index)
		return &structureFees{hash: sha256.Sum256(append(leaf, address.Binary()...))}
	}
	var next structureFees
	if n != nil {
		next = *n
	}
	if index&(1<<(bits-1)) == 0 {
		next.left = next.left.update(index, address, bits-1)
	} else {
		next.right = next.right.update(index, address, bits-1)
	}
	if next.left == nil && next.right == nil {
		return nil
	}
	left, right := next.left.digest(), next.right.digest()
	buf := append([]byte("UMIQO_STAKING_FEE_BRANCH\x00"), left[:]...)
	next.hash = sha256.Sum256(append(buf, right[:]...))
	return &next
}

func (l *stakingLedger) setRecipient(record *staking.Structure, recipient core.AccountID) error {
	if recipient.Kind != core.AccountUser || recipient.Validate() != nil {
		return errors.New("invalid staking fee address")
	}
	if recipient == record.Owner {
		recipient = core.AccountID{}
	}
	if recipient == record.FeeAddress {
		return nil
	}
	if l.live == nil || !l.live.PersonalAddresses() {
		return errors.New("staking fee addresses inactive")
	}
	record.FeeAddress = recipient
	l.fees = l.fees.update(record.Index, recipient, 31)
	return nil
}

func (s *Store) SetStructureFeeAddress(chain core.Hash, owner core.AccountID, index, nonce uint64, recipient core.AccountID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staking == nil || index == 0 || index > uint64(s.staking.records.Len()) {
		return errors.New("unknown staking structure")
	}
	record := s.staking.records.Get(int(index - 1))
	if record.Chain != chain || record.Owner != owner {
		return errors.New("only the structure owner can change the fee address")
	}
	key := string(owner.Binary())
	if nonce == math.MaxUint64 || nonce != s.nonces[key] {
		return ErrNonce
	}
	if record.DepositFeeRecipient() == recipient {
		return errors.New("unchanged staking fee address")
	}
	next := *s.staking
	if err := next.setRecipient(&record, recipient); err != nil {
		return err
	}
	next.records = s.staking.records.Clone()
	next.records.Set(int(index-1), record)
	s.staking = &next
	s.putNonce(key, nonce+1)
	return nil
}
