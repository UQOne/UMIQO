package state

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/uint128"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Store) SettleStaking(chain core.Hash, upgrade shielded.BridgeUpgrade, height, at uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	activation := upgrade.ActivationHeight
	if height < activation {
		return nil
	}
	if activation == 0 || s.staking == nil || activation < s.staking.policy.ActivationHeight || s.staking.policy.DepositFeeBPS != staking.DepositFeeBPS {
		return errors.New("staking execution not configured")
	}
	personal := upgrade.VersionAt(height) == shielded.BridgeUpgradeVersion
	var l staking.Ledger
	var err error
	if s.staking.live == nil {
		l, err = staking.NewLedger(chain, at)
	} else {
		if s.staking.liveActivation != activation || (s.staking.live.PersonalAddresses() && !personal) || (!s.staking.live.PersonalAddresses() && personal && height != upgrade.PersonalAddressesHeight) {
			return errors.New("staking execution activation mismatch")
		}
		if upgrade.VersionAt(height) == shielded.BridgeUpgradeVersionLegacy {
			l, err = s.staking.live.Settle(at)
		} else if height > 0 && upgrade.FiveTiersAt(height-1) {
			l, err = s.staking.live.SettleFiveTiers(at)
		} else {
			l, err = s.staking.live.SettleBlock(at)
		}
	}
	if err != nil {
		return err
	}
	if personal {
		l = l.WithPersonalAddresses()
	}
	next := *s.staking
	next.live = &l
	next.liveRoot = l.Root()
	next.liveActivation = activation
	s.staking = &next
	return nil
}
func (s *Store) StakingTime() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil || s.staking.live == nil {
		return 0
	}
	return s.staking.live.Time()
}
func (s *Store) StakingExecution() (staking.Ledger, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.staking == nil || s.staking.live == nil {
		return staking.Ledger{}, false
	}
	return s.staking.live.Clone(), true
}

func (s *Store) checkStakingBridgeLocked(o shielded.BridgeOperation, activation uint64, context [32]byte, height uint64, policy PrivacyAnchorPolicy, apply bool) error {
	if o.Chain != context || height < activation || height > o.ValidUntilHeight || s.staking == nil || s.staking.live == nil || s.staking.liveActivation != activation {
		return errors.New("staking bridge inactive or expired")
	}
	if int(s.shieldedTree.Count()) != s.shieldedCiphertexts.Len() || !s.acceptPrivacyAnchorLocked(o.Statement.Anchor, height, policy) {
		return errors.New("staking bridge anchor unavailable")
	}
	for _, nf := range o.Statement.Nullifiers {
		if nf != (shielded.Field{}) && s.shieldedNullifiers.Contains(nf) {
			return ErrNullifierSpent
		}
	}
	for _, cm := range o.Statement.Commitments {
		if s.shieldedTree.Contains(cm) {
			return errors.New("staking output already exists")
		}
	}
	if s.shieldedTree.Count()+2 > uint64(1)<<shielded.TreeDepth {
		return errors.New("shielded tree full")
	}
	if o.Structure == 0 || o.Structure > uint64(s.staking.records.Len()) {
		return errors.New("unknown staking structure")
	}
	record := s.staking.records.Get(int(o.Structure - 1))
	if record.ID != core.Hash(o.StructureID) || record.Chain != core.Hash(context) {
		return errors.New("staking structure context mismatch")
	}
	l := s.staking.live.Clone()
	pool, supply := s.shieldedPool, s.totalSupply
	var err error
	var fee uint64
	var feeBalances map[string]NativeBalanceObject
	switch o.Action {
	case shielded.BridgeDeposit:
		burn := o.Statement.Burn
		if burn[0] != 0 || burn[1] > staking.MaxSupply || pool < burn[1] {
			return ErrInsufficientBalance
		}
		l, _, fee, err = l.Deposit(s.staking.policy, o.Structure, record.ID, burn[1], core.Hash(o.TicketID))
		if err != nil {
			return err
		}
		pool -= burn[1]
		feeBalances = make(map[string]NativeBalanceObject, 1)
		if l.PersonalAddresses() {
			err = s.adjustStakeBalanceLocked(feeBalances, record.DepositFeeRecipient(), 0, fee)
		} else {
			var payee core.AccountID
			payee, err = core.ParseAddress(s.staking.policy.FeeRecipient)
			if err == nil {
				err = s.adjustStakeBalanceLocked(feeBalances, payee, 0, fee)
			}
		}
		if err != nil {
			return err
		}
	case shielded.BridgeDepositClaim:
		var ticket staking.Ticket
		l, ticket, err = l.ClaimDeposit(o.TicketIndex, core.Hash(o.TicketID))
		if err != nil {
			return err
		}
		if ticket.Structure != o.Structure || ticket.Shares != o.Statement.Mint {
			return errors.New("deposit share entitlement mismatch")
		}
	case shielded.BridgeWithdraw:
		var minted uint64
		l, _, minted, err = l.RequestWithdrawal(o.Structure, o.Statement.Burn, core.Hash(o.TicketID))
		if err != nil {
			return err
		}
		if supply > staking.MaxSupply-minted {
			return errors.New("staking emission exhausted")
		}
		supply += minted
	case shielded.BridgeWithdrawClaim:
		var ticket staking.Ticket
		l, ticket, err = l.ClaimWithdrawal(o.TicketIndex, core.Hash(o.TicketID))
		if err != nil {
			return err
		}
		if ticket.Structure != o.Structure || o.Statement.Mint != uint128.From64(ticket.Amount) || pool > staking.MaxSupply-ticket.Amount {
			return errors.New("withdrawal entitlement mismatch")
		}
		pool += ticket.Amount
	default:
		return errors.New("unknown staking bridge operation")
	}
	if supply != staking.InitialSupply+l.Issued() || supply > staking.MaxSupply {
		return errors.New("staking supply invariant")
	}
	if !apply {
		return nil
	}
	next := *s.staking
	next.live = &l
	next.liveRoot = l.Root()
	s.writablePrivacyTree()
	if err = s.shieldedTree.AppendPair(o.Statement.Commitments); err != nil {
		return err
	}
	s.staking = &next
	s.shieldedPool, s.totalSupply = pool, supply
	for key, balance := range feeBalances {
		s.putBalance(key, balance)
	}
	for _, nf := range o.Statement.Nullifiers {
		if nf != (shielded.Field{}) {
			s.shieldedNullifiers.Add(nf)
			s.index.put(keyShieldedSpend, nf[:], nil)
		}
	}
	for i, ct := range o.Ciphertexts {
		s.appendShieldedRecord(o.Statement.Commitments[i], ct)
	}
	return nil
}
