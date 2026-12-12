package staking

import (
	"encoding/hex"
	"math/big"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/uint128"
)

type poolWire struct {
	Index     uint64       `json:"index"`
	ID        core.Hash    `json:"id"`
	Principal uint64       `json:"principal,string"`
	Shares    uint128.Uint `json:"shares"`
	Balance   string       `json:"balance"`
}

type LedgerSnapshot struct {
	Version   uint32     `json:"version"`
	Context   core.Hash  `json:"context"`
	Time      uint64     `json:"time"`
	Reserved  string     `json:"reserved"`
	Retired   string     `json:"retired"`
	Issued    uint64     `json:"issued,string"`
	Principal uint64     `json:"principal,string"`
	Claims    uint64     `json:"claims,string"`
	Pools     []poolWire `json:"pools"`
	Tickets   []Ticket   `json:"tickets"`
	Claimed   []uint64   `json:"claimed"`
}

func (l Ledger) poolsWire() []poolWire {
	rows := make([]poolWire, len(l.pools))
	for i, p := range l.pools {
		rows[i] = poolWire{p.Index, p.ID, p.Principal, p.Shares, p.Balance.String()}
	}
	return rows
}

func (l Ledger) Snapshot() LedgerSnapshot {
	version := uint32(1)
	if l.personalAddresses {
		version = 2
	}
	out := LedgerSnapshot{
		Version:   version,
		Context:   l.context,
		Time:      l.time,
		Reserved:  l.reserved.String(),
		Retired:   l.retired.String(),
		Issued:    l.issued,
		Principal: l.principal,
		Claims:    l.claims,
		Pools:     l.poolsWire(),
		Tickets:   make([]Ticket, 0, l.tickets.Len()),
		Claimed:   make([]uint64, 0, l.claimOrder.Len()),
	}
	l.tickets.Range(func(_ int, t Ticket) { out.Tickets = append(out.Tickets, t) })
	l.claimOrder.Range(func(_ int, i uint64) { out.Claimed = append(out.Claimed, i) })
	return out
}

func (l Ledger) Root() core.Hash {
	domain := "UMIQO_STAKING_LEDGER_V1\x00"
	if l.personalAddresses {
		domain = "UMIQO_STAKING_LEDGER_V2\x00"
	}
	return appendLiveRoot(domain, l.context, struct {
		Time                      uint64
		Reserved, Retired         string
		Issued, Principal, Claims uint64
		Pools                     []poolWire
		TicketRoot, ClaimRoot     core.Hash
	}{l.time, l.reserved.String(), l.retired.String(), l.issued, l.principal, l.claims, l.poolsWire(), l.ticketRoot, l.claimRoot})
}

func parseAmount(s string) (Amount, error) {
	if len(s) != 48 {
		return Amount{}, ErrLive
	}
	raw, e := hex.DecodeString(s)
	if e != nil || hex.EncodeToString(raw) != s {
		return Amount{}, ErrLive
	}
	return amountFromBytes(raw), nil
}

func RestoreLedger(s LedgerSnapshot, expected, context core.Hash) (Ledger, error) {
	if (s.Version != 1 && s.Version != 2) || s.Context != context || expected == (core.Hash{}) || len(s.Pools) > MaxActivePools || uint64(len(s.Tickets)) > MaxTickets {
		return Ledger{}, ErrLive
	}
	l, e := NewLedger(context, s.Time)
	if e != nil {
		return l, e
	}
	l.personalAddresses = s.Version == 2
	l.reserved, e = parseAmount(s.Reserved)
	if e != nil {
		return Ledger{}, e
	}
	l.retired, e = parseAmount(s.Retired)
	if e != nil {
		return Ledger{}, e
	}
	l.issued, l.principal, l.claims = s.Issued, s.Principal, s.Claims
	for _, r := range s.Pools {
		b, e := parseAmount(r.Balance)
		if e != nil {
			return Ledger{}, e
		}
		l.pools = append(l.pools, Pool{r.Index, r.ID, r.Principal, r.Shares, b})
	}
	var outstanding uint64
	for i, t := range s.Tickets {
		if t.Index != uint64(i)+1 || t.Structure == 0 || (t.Kind != "deposit" && t.Kind != "withdraw" && t.Kind != "address") || (t.Kind != "withdraw" && (t.Shares.IsZero() || t.Amount != 0)) || (t.Kind == "withdraw" && (!t.Shares.IsZero() || t.Amount == 0 || t.Amount > MaxSupply)) {
			return Ledger{}, ErrLive
		}
		if t.Kind == "address" {
			if !l.personalAddresses {
				return Ledger{}, ErrLive
			}
			owner, err := core.ParseAddress(t.Owner)
			if err != nil || owner.Kind != core.AccountUser {
				return Ledger{}, ErrLive
			}
		} else if t.Owner != "" {
			return Ledger{}, ErrLive
		}
		l, _, e = l.addTicket(t)
		if e != nil {
			return Ledger{}, e
		}
	}
	for _, index := range s.Claimed {
		t, ok := l.Ticket(index)
		if !ok {
			return Ledger{}, ErrLive
		}
		l, e = l.claim(t)
		if e != nil {
			return Ledger{}, e
		}
	}
	publicShares := make(map[uint64]*big.Int)
	for _, t := range s.Tickets {
		if t.Kind == "address" && !l.TicketClaimed(t.Index) {
			head, ok := l.addressPosition(t.Structure, t.Owner)
			pool, found := l.Pool(t.Structure)
			sum := publicShares[t.Structure]
			if sum == nil {
				sum = new(big.Int)
				publicShares[t.Structure] = sum
			}
			sum.Add(sum, t.Shares.Big())
			if !ok || head.Index != t.Index || !found || sum.Cmp(pool.Shares.Big()) > 0 {
				return Ledger{}, ErrLive
			}
		}
		if t.Kind == "withdraw" && !l.TicketClaimed(t.Index) {
			if t.Amount > MaxSupply-outstanding {
				return Ledger{}, ErrLive
			}
			outstanding += t.Amount
		}
	}
	if outstanding != l.claims || !l.valid() || l.Root() != expected {
		return Ledger{}, ErrLive
	}
	return l, nil
}
