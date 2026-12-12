package state

import (
	"encoding/hex"
	"errors"
	"math"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Store) adjustStakeBalanceLocked(changes map[string]NativeBalanceObject, account core.AccountID, debit, credit uint64) error {
	key := hex.EncodeToString(account.Binary())
	b, ok := changes[key]
	if !ok {
		b = s.balances[key]
		if b.Version == math.MaxUint64 {
			return ErrBalanceOverflow
		}
		b.Version++
	}
	if b.Amount < debit {
		return ErrInsufficientBalance
	}
	b.Amount -= debit
	if credit > staking.MaxSupply || b.Amount > staking.MaxSupply-credit {
		return ErrBalanceOverflow
	}
	b.Amount += credit
	b.AssetID = core.NativeAssetUMIQ
	b.Owner = key
	changes[key] = b
	return nil
}
func (s *Store) ApplyStakeDeposit(sender core.AccountID, dest core.StakeAddress, nonce, gross uint64, id core.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staking == nil || s.staking.live == nil || !s.staking.live.PersonalAddresses() {
		return errors.New("personal staking addresses inactive")
	}
	if _, err := dest.Binary(); err != nil {
		return err
	}
	if int64(dest.Index) > int64(s.staking.records.Len()) {
		return errors.New("unknown staking structure")
	}
	record := s.staking.records.Get(int(dest.Index - 1))
	if record.Code != dest.Code {
		return errors.New("staking address prefix differs from structure")
	}
	key := string(sender.Binary())
	if sender.Kind != core.AccountUser || sender.Validate() != nil || nonce == math.MaxUint64 || s.nonces[key] != nonce {
		return ErrNonce
	}
	changes := make(map[string]NativeBalanceObject, 3)
	if err := s.adjustStakeBalanceLocked(changes, sender, gross, 0); err != nil {
		return err
	}
	l, _, fee, err := s.staking.live.DepositAddress(s.staking.policy, record.Index, record.ID, gross, id, dest.Owner)
	if err != nil {
		return err
	}
	if err = s.adjustStakeBalanceLocked(changes, record.DepositFeeRecipient(), 0, fee); err != nil {
		return err
	}
	next := *s.staking
	next.live = &l
	next.liveRoot = l.Root()
	for k, b := range changes {
		s.putBalance(k, b)
	}
	s.staking = &next
	s.putNonce(key, nonce+1)
	return nil
}
func (s *Store) WithdrawStakeAddress(signer core.AccountID, index, nonce uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.staking == nil || s.staking.live == nil || !s.staking.live.PersonalAddresses() {
		return 0, errors.New("personal staking addresses inactive")
	}
	key := string(signer.Binary())
	if signer.Kind != core.AccountUser || signer.Validate() != nil || nonce == math.MaxUint64 || s.nonces[key] != nonce {
		return 0, ErrNonce
	}
	l, amount, minted, err := s.staking.live.WithdrawAddress(index, signer)
	if err != nil {
		return 0, errors.New("no redeemable stake for signing account in this structure")
	}
	if minted > staking.MaxSupply || s.totalSupply > staking.MaxSupply-minted || s.totalSupply+minted != staking.InitialSupply+l.Issued() {
		return 0, ErrBalanceOverflow
	}
	changes := make(map[string]NativeBalanceObject, 1)
	if err = s.adjustStakeBalanceLocked(changes, signer, 0, amount); err != nil {
		return 0, err
	}
	next := *s.staking
	next.live = &l
	next.liveRoot = l.Root()
	for k, b := range changes {
		s.putBalance(k, b)
	}
	s.staking = &next
	s.totalSupply += minted
	s.putNonce(key, nonce+1)
	return amount, nil
}
