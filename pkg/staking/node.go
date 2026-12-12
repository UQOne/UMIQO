package staking

import (
	"math/big"

	"github.com/UQOne/UMIQO/pkg/core"
)

const NodeMinimum = uint64(50_000) * core.NanoUMIQPerUMIQ

func (l Ledger) ActiveNodeStake(owner core.AccountID) uint64 {
	if !l.personalAddresses || owner.Kind != core.AccountUser {
		return 0
	}
	addr, err := owner.Address()
	if err != nil {
		return 0
	}
	var total uint64
	for _, p := range l.pools {
		t, ok := l.addressPosition(p.Index, addr)
		if !ok {
			continue
		}
		amount := addressValue(p, t)
		if amount > MaxSupply-total {
			return 0
		}
		total += amount
	}
	return total
}

func addressValue(p Pool, t Ticket) uint64 {
	raw := new(big.Int).Mul(p.Balance.big(), t.Shares.Big())
	raw.Quo(raw, p.Shares.Big())
	return raw.Rsh(raw, 128).Uint64()
}
