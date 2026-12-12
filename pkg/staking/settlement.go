package staking

import (
	"math/big"
	"sort"

	"github.com/UQOne/UMIQO/pkg/core"
)

func rateIndex(value Amount) int { i, _ := RateIndex(HistoricalRateBPS(value.FloorNano())); return i }

func growStructure(value Amount, seconds uint64) Amount {
	for seconds > 0 {
		tier := rateIndex(value)
		end := grow(value, tier, seconds)
		if tier == RateCount-1 || rateIndex(end) == tier {
			return end
		}
		lo, hi := uint64(0), seconds
		for hi-lo > 1 {
			mid := lo + (hi-lo)/2
			if rateIndex(grow(value, tier, mid)) > tier {
				hi = mid
			} else {
				lo = mid
			}
		}
		value = grow(value, tier, hi)
		seconds -= hi
	}
	return value
}

func (l Ledger) demand(seconds uint64, limit Amount, growth func(Amount, uint64) Amount) ([]Amount, Amount, bool) {
	values := make([]Amount, len(l.pools))
	var total Amount
	exceeds := false
	for i, p := range l.pools {
		value := growth(p.Balance, seconds)
		reward, _ := value.sub(p.Balance)
		values[i] = reward
		if !exceeds {
			left, _ := limit.sub(total)
			if reward.Compare(left) > 0 {
				exceeds = true
			} else {
				total, _ = total.add(reward)
			}
		}
	}
	return values, total, exceeds
}

func (l Ledger) credit(rewards []Amount) Ledger {
	next := l.Clone()
	next.pools = append([]Pool(nil), l.pools...)
	for i, r := range rewards {
		next.pools[i].Balance, _ = next.pools[i].Balance.add(r)
		next.reserved, _ = next.reserved.add(r)
	}
	return next
}

func (l Ledger) Settle(at uint64) (Ledger, error) {
	return l.settle(at, growStructure)
}

func (l Ledger) SettleBlock(at uint64) (Ledger, error) {
	return l.settle(at, func(balance Amount, seconds uint64) Amount {
		return grow(balance, rateIndex(balance), seconds)
	})
}

func (l Ledger) SettleFiveTiers(at uint64) (Ledger, error) {
	return l.settle(at, func(balance Amount, seconds uint64) Amount {
		i, _ := RateIndex(MonthlyRateBPS(balance.FloorNano()))
		return grow(balance, i, seconds)
	})
}

func (l Ledger) settle(at uint64, growth func(Amount, uint64) Amount) (Ledger, error) {
	if at < l.time || !l.valid() {
		return l, ErrLive
	}
	if at == l.time {
		return l, nil
	}
	next := l.Clone()
	next.time = at
	remaining, _ := NanoAmount(RewardBudget).sub(l.reserved)
	if remaining.IsZero() || len(l.pools) == 0 {
		return next, nil
	}
	seconds := at - l.time
	rewards, _, excess := l.demand(seconds, remaining, growth)
	if !excess {
		next = l.credit(rewards)
		next.time = at
		return next, nil
	}
	lo, hi := uint64(0), seconds
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		_, _, over := l.demand(mid, remaining, growth)
		if over {
			hi = mid
		} else {
			lo = mid
		}
	}
	full, total, _ := l.demand(lo, remaining, growth)
	next = l.credit(full)
	next.time = at
	left, _ := remaining.sub(total)
	if !left.IsZero() {
		following, _, _ := l.demand(lo+1, remaining, growth)
		weights := make([]*big.Int, len(full))
		sum := new(big.Int)
		for i := range full {
			delta, _ := following[i].sub(full[i])
			weights[i] = delta.big()
			sum.Add(sum, weights[i])
		}
		if sum.Sign() == 0 {
			return l, ErrLive
		}
		allocated := make([]Amount, len(full))
		remainders := make([]*big.Int, len(full))
		used := new(big.Int)
		for i, w := range weights {
			q, r := new(big.Int), new(big.Int)
			q.QuoRem(new(big.Int).Mul(left.big(), w), sum, r)
			allocated[i] = amountFromBig(q)
			remainders[i] = r
			used.Add(used, q)
		}
		order := make([]int, len(full))
		for i := range order {
			order[i] = i
		}
		sort.Slice(order, func(i, j int) bool {
			c := remainders[order[i]].Cmp(remainders[order[j]])
			if c != 0 {
				return c > 0
			}
			return l.pools[order[i]].Index < l.pools[order[j]].Index
		})
		rest := new(big.Int).Sub(left.big(), used)
		if !rest.IsUint64() || rest.Uint64() > uint64(len(order)) {
			return l, ErrLive
		}
		for _, i := range order[:int(rest.Uint64())] {
			allocated[i], _ = allocated[i].add(Amount{words: [3]uint64{1, 0, 0}})
		}
		next = next.credit(allocated)
	}
	if !next.valid() {
		return l, ErrLive
	}
	return next, nil
}

func (l Ledger) valid() bool {
	if l.context == (core.Hash{}) || len(l.pools) > MaxActivePools || l.reserved.Compare(NanoAmount(RewardBudget)) > 0 || l.issued > l.reserved.FloorNano() || l.principal > MaxSupply || l.claims > MaxSupply {
		return false
	}
	var balances Amount
	var principal uint64
	var previous uint64
	for _, p := range l.pools {
		if p.Index <= previous || p.ID == (core.Hash{}) || p.Shares.IsZero() || p.Balance.Compare(NanoAmount(p.Principal)) < 0 || p.Principal > MaxSupply-principal {
			return false
		}
		previous = p.Index
		principal += p.Principal
		var ok bool
		balances, ok = balances.add(p.Balance)
		if !ok {
			return false
		}
	}
	if principal != l.principal {
		return false
	}
	expected, ok := NanoAmount(principal).add(l.reserved)
	if !ok {
		return false
	}
	expected, ok = expected.sub(NanoAmount(l.issued))
	if !ok {
		return false
	}
	expected, ok = expected.sub(l.retired)
	return ok && balances == expected
}
