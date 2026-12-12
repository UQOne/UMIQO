package state

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Store) InitializeUMIQ(allocations []GenesisAllocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.totalSupply != 0 || len(s.balances) != 0 {
		return errors.New("native UMIQ ledger already initialized")
	}
	for _, allocation := range allocations {
		ownerBytes, err := canonicalAccountBytes(allocation.Owner)
		if err != nil || allocation.Amount == 0 {
			return errors.New("invalid genesis UMIQ allocation")
		}
		owner := hex.EncodeToString(ownerBytes)
		current := s.balances[owner]
		amount, carry := bits.Add64(current.Amount, allocation.Amount, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		total, carry := bits.Add64(s.totalSupply, allocation.Amount, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		s.putBalance(owner, NativeBalanceObject{Owner: owner, AssetID: core.NativeAssetUMIQ, Amount: amount, Version: current.Version + 1})
		s.totalSupply = total
	}
	return nil
}

func (s *Store) BalanceUMIQ(owner []byte) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	canonical, err := canonicalAccountBytes(owner)
	if err != nil {
		return 0
	}
	return s.balances[hex.EncodeToString(canonical)].Amount
}

func (s *Store) TotalSupplyUMIQ() uint64 { s.mu.RLock(); defer s.mu.RUnlock(); return s.totalSupply }

func (s *Store) ShieldedPoolUMIQ() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.shieldedPool
}

func (s *Store) TransferUMIQ(from, to []byte, amount uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	from, err := canonicalAccountBytes(from)
	if err != nil {
		return err
	}
	to, err = canonicalAccountBytes(to)
	if err != nil {
		return err
	}
	return s.transferLocked(hex.EncodeToString(from), hex.EncodeToString(to), amount)
}

func (s *Store) transferLocked(fromKey, toKey string, amount uint64) error {
	if amount == 0 {
		return errors.New("UMIQ transfer amount must be positive")
	}
	fromObject := s.balances[fromKey]
	if fromObject.Amount < amount {
		return ErrInsufficientBalance
	}
	toObject := s.balances[toKey]
	if fromKey != toKey {
		newRecipient, carry := bits.Add64(toObject.Amount, amount, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		fromObject.Amount -= amount
		fromObject.Owner, fromObject.AssetID, fromObject.Version = fromKey, core.NativeAssetUMIQ, fromObject.Version+1
		toObject.Amount = newRecipient
		toObject.Owner, toObject.AssetID, toObject.Version = toKey, core.NativeAssetUMIQ, toObject.Version+1
		s.putBalance(fromKey, fromObject)
		s.putBalance(toKey, toObject)
	}
	return nil
}

func canonicalAccountBytes(value []byte) ([]byte, error) {
	if _, err := core.ParseAccountID(value); err == nil {
		return value, nil
	}
	if signing.ValidPublic(value) {
		id, err := core.UserAccountID(value)
		if err != nil {
			return nil, err
		}
		return id.Binary(), nil
	}
	return nil, errors.New("invalid account ID")
}

func (s *Store) CheckSupplyInvariant() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking != nil && s.totalSupply > s.staking.policy.MaxSupplyNano {
		return errors.New("native UMIQ supply exceeds staking policy cap")
	}
	var sum uint64
	for _, balance := range s.balances {
		var carry uint64
		sum, carry = bits.Add64(sum, balance.Amount, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
	}
	var carry uint64
	sum, carry = bits.Add64(sum, s.shieldedPool, 0)
	if carry != 0 {
		return ErrBalanceOverflow
	}
	if s.staking != nil && s.staking.live != nil {
		l := s.staking.live
		if s.totalSupply != staking.InitialSupply+l.Issued() {
			return errors.New("staking issued supply mismatch")
		}
		for _, escrow := range []uint64{l.Principal(), l.Claims()} {
			sum, carry = bits.Add64(sum, escrow, 0)
			if carry != 0 {
				return ErrBalanceOverflow
			}
		}
	}
	if sum != s.totalSupply {
		return fmt.Errorf("native UMIQ supply invariant: public+shielded+staking=%d supply=%d", sum, s.totalSupply)
	}
	return nil
}
