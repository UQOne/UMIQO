package staking

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/UQOne/UMIQO/pkg/core"
)

func (l Ledger) WithPersonalAddresses() Ledger { l.personalAddresses = true; return l }
func (l Ledger) PersonalAddresses() bool       { return l.personalAddresses }

func positionKey(index uint64, owner string) [32]byte {
	key := binary.BigEndian.AppendUint64(nil, index)
	return sha256.Sum256(append(key, owner...))
}
func (l Ledger) addressPosition(index uint64, owner string) (Ticket, bool) {
	i, ok := l.addressHeads.Get(positionKey(index, owner))
	if !ok || l.TicketClaimed(i) {
		return Ticket{}, false
	}
	t, ok := l.Ticket(i)
	return t, ok && t.Kind == "address" && t.Owner == owner && t.Structure == index
}

func (l Ledger) AddressBalance(index uint64, owner core.AccountID) uint64 {
	addr, err := owner.Address()
	if err != nil {
		return 0
	}
	t, ok := l.addressPosition(index, addr)
	if !ok {
		return 0
	}
	p, ok := l.Pool(index)
	if !ok {
		return 0
	}
	return addressValue(p, t)
}
func (l Ledger) DepositAddress(policy Policy, index uint64, id core.Hash, gross uint64, ticketID core.Hash, owner core.AccountID) (Ledger, Ticket, uint64, error) {
	addr, err := owner.Address()
	if !l.personalAddresses || err != nil || owner.Kind != core.AccountUser {
		return l, Ticket{}, 0, ErrLive
	}
	next, t, fee, err := l.deposit(policy, index, id, gross, ticketID, addr)
	if err == nil && gross-fee == 1 && next.AddressBalance(index, owner) == 0 {
		return l, Ticket{}, 0, ErrLive
	}
	return next, t, fee, err
}
func (l Ledger) WithdrawAddress(index uint64, signer core.AccountID) (Ledger, uint64, uint64, error) {
	addr, err := signer.Address()
	if err != nil || signer.Kind != core.AccountUser {
		return l, 0, 0, ErrLive
	}
	t, ok := l.addressPosition(index, addr)
	if !ok {
		return l, 0, 0, ErrLive
	}
	next, err := l.claim(t)
	if err != nil {
		return l, 0, 0, err
	}
	next, payment, minted, err := next.redeem(index, t.Shares, core.Hash{}, true)
	if err != nil {
		return l, 0, 0, err
	}
	return next, payment.Amount, minted, nil
}
