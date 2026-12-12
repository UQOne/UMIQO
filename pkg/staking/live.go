package staking

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/uint128"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

const MaxActivePools = 1024
const MaxTickets = uint64(1<<31 - 1)

var ErrLive = errors.New("invalid staking ledger transition")

type Pool struct {
	Index     uint64
	ID        core.Hash
	Principal uint64
	Shares    uint128.Uint
	Balance   Amount
}

type Ticket struct {
	Index     uint64       `json:"index"`
	ID        core.Hash    `json:"id"`
	Structure uint64       `json:"structure"`
	Kind      string       `json:"kind"`
	Shares    uint128.Uint `json:"shares"`
	Amount    uint64       `json:"amount,string"`
	Owner     string       `json:"owner,omitempty"`
}

type Ledger struct {
	personalAddresses         bool
	context                   core.Hash
	time                      uint64
	reserved, retired         Amount
	issued, principal, claims uint64
	pools                     []Pool
	tickets                   persistent.Vector[Ticket]
	ticketIDs                 persistent.Index
	addressHeads              persistent.Index
	claimed                   persistent.Set
	claimOrder                persistent.Vector[uint64]
	ticketRoot, claimRoot     core.Hash
}

func NewLedger(context core.Hash, at uint64) (Ledger, error) {
	if context == (core.Hash{}) {
		return Ledger{}, ErrLive
	}
	return Ledger{context: context, time: at}, nil
}

func (l Ledger) Clone() Ledger {
	l.tickets = l.tickets.Clone()
	l.claimOrder = l.claimOrder.Clone()
	return l
}

func (l Ledger) Time() uint64       { return l.time }
func (l Ledger) Context() core.Hash { return l.context }
func (l Ledger) Reserved() Amount   { return l.reserved }
func (l Ledger) Issued() uint64     { return l.issued }
func (l Ledger) Principal() uint64  { return l.principal }
func (l Ledger) Claims() uint64     { return l.claims }
func (l Ledger) ActivePools() int   { return len(l.pools) }
func (l Ledger) Pool(index uint64) (Pool, bool) {
	i := sort.Search(len(l.pools), func(i int) bool { return l.pools[i].Index >= index })
	if i < len(l.pools) && l.pools[i].Index == index {
		return l.pools[i], true
	}
	return Pool{}, false
}

func (l Ledger) Ticket(index uint64) (Ticket, bool) {
	if index == 0 || index > uint64(l.tickets.Len()) {
		return Ticket{}, false
	}
	return l.tickets.Get(int(index - 1)), true
}

func ticketKey(index uint64) (k [32]byte)        { binary.BigEndian.PutUint64(k[24:], index); return }
func (l Ledger) TicketClaimed(index uint64) bool { return l.claimed.Contains(ticketKey(index)) }
func (l Ledger) TicketCount() uint64             { return uint64(l.tickets.Len()) }
func (l Ledger) TicketByID(id core.Hash) (Ticket, bool) {
	index, ok := l.ticketIDs.Get(id)
	if !ok {
		return Ticket{}, false
	}
	return l.Ticket(index)
}

func (l Ledger) replacePool(p Pool) Ledger {
	next := l.Clone()
	i := sort.Search(len(l.pools), func(i int) bool { return l.pools[i].Index >= p.Index })
	next.pools = append([]Pool(nil), l.pools...)
	if i < len(l.pools) && l.pools[i].Index == p.Index {
		if p.Shares.IsZero() {
			next.pools = append(next.pools[:i], next.pools[i+1:]...)
		} else {
			next.pools[i] = p
		}
	} else if !p.Shares.IsZero() {
		next.pools = append(next.pools, Pool{})
		copy(next.pools[i+1:], next.pools[i:])
		next.pools[i] = p
	}
	return next
}

func appendLiveRoot(domain string, previous core.Hash, value any) core.Hash {
	raw, _ := json.Marshal(value)
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(previous[:])
	h.Write(raw)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

func (l Ledger) addTicket(t Ticket) (Ledger, Ticket, error) {
	_, duplicate := l.ticketIDs.Get(t.ID)
	if t.ID == (core.Hash{}) || duplicate || uint64(l.tickets.Len()) >= MaxTickets {
		return l, Ticket{}, ErrLive
	}
	next := l.Clone()
	t.Index = uint64(next.tickets.Len()) + 1
	next.tickets.Append(t)
	next.ticketIDs.Add(t.ID, t.Index)
	if t.Kind == "address" {
		next.addressHeads.Set(positionKey(t.Structure, t.Owner), t.Index)
	}
	next.ticketRoot = appendLiveRoot("UMIQO_STAKE_TICKETS_V1\x00", next.ticketRoot, t)
	return next, t, nil
}

func (l Ledger) claim(t Ticket) (Ledger, error) {
	if l.TicketClaimed(t.Index) {
		return l, ErrLive
	}
	next := l.Clone()
	next.claimed.Add(ticketKey(t.Index))
	next.claimOrder.Append(t.Index)
	next.claimRoot = appendLiveRoot("UMIQO_STAKE_CLAIMS_V1\x00", next.claimRoot, t.Index)
	return next, nil
}

func (l Ledger) Deposit(policy Policy, index uint64, id core.Hash, gross uint64, ticketID core.Hash) (Ledger, Ticket, uint64, error) {
	return l.deposit(policy, index, id, gross, ticketID, "")
}

func (l Ledger) deposit(policy Policy, index uint64, id core.Hash, gross uint64, ticketID core.Hash, owner string) (Ledger, Ticket, uint64, error) {
	quote, err := policy.QuoteDeposit(gross)
	if err != nil || index == 0 || id == (core.Hash{}) {
		return l, Ticket{}, 0, ErrLive
	}
	p, found := l.Pool(index)
	if !found {
		if len(l.pools) >= MaxActivePools {
			return l, Ticket{}, 0, errors.New("active staking structure limit reached")
		}
		p = Pool{Index: index, ID: id}
	} else if p.ID != id {
		return l, Ticket{}, 0, ErrLive
	}
	net := quote.StakeNano
	var shares *big.Int
	if p.Shares.IsZero() {
		shares = new(big.Int).Lsh(new(big.Int).SetUint64(net), 64)
	} else {
		shares = new(big.Int).Mul(NanoAmount(net).big(), p.Shares.Big())
		shares.Quo(shares, p.Balance.big())
	}
	minted, err := uint128.FromBig(shares)
	if err != nil || minted.IsZero() {
		return l, Ticket{}, 0, ErrLive
	}
	totalShares, err := uint128.FromBig(new(big.Int).Add(p.Shares.Big(), shares))
	if err != nil || p.Principal > MaxSupply-net || l.principal > MaxSupply-net {
		return l, Ticket{}, 0, ErrLive
	}
	p.Shares = totalShares
	p.Principal += net
	var ok bool
	p.Balance, ok = p.Balance.add(NanoAmount(net))
	if !ok {
		return l, Ticket{}, 0, ErrLive
	}
	next := l.replacePool(p)
	next.principal += net
	ticket := Ticket{ID: ticketID, Structure: index, Kind: "deposit", Shares: minted}
	if owner != "" {
		ticket.Kind, ticket.Owner = "address", owner
		if old, ok := l.addressPosition(index, owner); ok {
			ticket.Shares, err = uint128.FromBig(new(big.Int).Add(old.Shares.Big(), minted.Big()))
			if err != nil {
				return l, Ticket{}, 0, err
			}
			next, err = next.claim(old)
			if err != nil {
				return l, Ticket{}, 0, err
			}
		}
	}
	next, t, err := next.addTicket(ticket)
	if err != nil {
		return l, Ticket{}, 0, err
	}
	if !next.valid() {
		return l, Ticket{}, 0, ErrLive
	}
	return next, t, quote.FeeNano, nil
}

func (l Ledger) ClaimDeposit(index uint64, id core.Hash) (Ledger, Ticket, error) {
	t, ok := l.Ticket(index)
	if !ok || t.ID != id || t.Kind != "deposit" {
		return l, Ticket{}, ErrLive
	}
	next, err := l.claim(t)
	return next, t, err
}

func (l Ledger) RequestWithdrawal(index uint64, shares uint128.Uint, ticketID core.Hash) (Ledger, Ticket, uint64, error) {
	return l.redeem(index, shares, ticketID, false)
}

func (l Ledger) redeem(index uint64, shares uint128.Uint, ticketID core.Hash, direct bool) (Ledger, Ticket, uint64, error) {
	p, ok := l.Pool(index)
	if !ok || shares.IsZero() || shares.Compare(p.Shares) > 0 {
		return l, Ticket{}, 0, ErrLive
	}
	share := shares.Big()
	denom := p.Shares.Big()
	raw := new(big.Int).Mul(p.Balance.big(), share)
	raw.Quo(raw, denom)
	value := new(big.Int).Rsh(raw, 128)
	if !value.IsUint64() || value.Sign() == 0 {
		return l, Ticket{}, 0, ErrLive
	}
	amount := value.Uint64()
	principalBig := new(big.Int).Mul(new(big.Int).SetUint64(p.Principal), share)
	principalBig.Quo(principalBig, denom)
	principal := principalBig.Uint64()
	if amount < principal {
		return l, Ticket{}, 0, ErrLive
	}
	reward := amount - principal
	if l.personalAddresses {
		spendableReward := p.Balance.FloorNano() - p.Principal
		if reward > spendableReward {
			reward = spendableReward
			principal = amount - reward
		}
	}
	if amount > MaxSupply || l.issued > l.reserved.FloorNano() || reward > l.reserved.FloorNano()-l.issued || l.claims > MaxSupply-amount {
		return l, Ticket{}, 0, ErrLive
	}
	p.Principal -= principal
	p.Shares, _ = uint128.FromBig(new(big.Int).Sub(denom, share))
	p.Balance, ok = p.Balance.sub(NanoAmount(amount))
	if !ok {
		return l, Ticket{}, 0, ErrLive
	}
	next := l.replacePool(p)
	next.principal -= principal
	next.issued += reward
	if !direct {
		next.claims += amount
	}
	if p.Shares.IsZero() {
		if p.Principal != 0 || p.Balance.FloorNano() != 0 {
			return l, Ticket{}, 0, ErrLive
		}
		next.retired, ok = next.retired.add(p.Balance)
		if !ok {
			return l, Ticket{}, 0, ErrLive
		}
	}
	t := Ticket{ID: ticketID, Structure: index, Kind: "withdraw", Amount: amount}
	var err error
	if !direct {
		next, t, err = next.addTicket(t)
	}
	if err != nil {
		return l, Ticket{}, 0, err
	}
	if !next.valid() {
		return l, Ticket{}, 0, ErrLive
	}
	return next, t, reward, nil
}

func (l Ledger) ClaimWithdrawal(index uint64, id core.Hash) (Ledger, Ticket, error) {
	t, ok := l.Ticket(index)
	if !ok || t.ID != id || t.Kind != "withdraw" || l.claims < t.Amount {
		return l, Ticket{}, ErrLive
	}
	next, err := l.claim(t)
	if err != nil {
		return l, Ticket{}, err
	}
	next.claims -= t.Amount
	return next, t, nil
}
