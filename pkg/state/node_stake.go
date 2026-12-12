package state

import (
	"bytes"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Store) WalletNodeStake(owner core.AccountID) (uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l := s.staking
	if l == nil || l.live == nil || !l.live.PersonalAddresses() {
		return 0, false
	}
	return l.live.ActiveNodeStake(owner), true
}

func (s *Store) NodeAccess(creator string, public []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if creator != "" {
		for _, v := range s.validatorSets[s.epoch.CurrentEpoch].Validators {
			if v.ValidatorID == creator && bytes.Equal(v.ConsensusKey, public) {
				return true
			}
		}
	}
	if !signing.IsHybrid(public) || s.staking == nil || s.staking.live == nil {
		return false
	}
	owner, err := core.UserAccountID(public)
	if err != nil {
		return false
	}
	enrolled := s.accountSignerLocked(owner.Binary())
	if (signing.IsMigratedAccount(public) || len(enrolled) > 0) && !bytes.Equal(enrolled, public) {
		return false
	}
	return s.staking.live.ActiveNodeStake(owner) >= staking.NodeMinimum
}
