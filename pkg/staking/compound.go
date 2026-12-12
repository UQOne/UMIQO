package staking

import (
	"errors"
	"math/big"
)

const MonthSeconds = uint64(2_592_000)
const RateCount = 7

var ErrAccrual = errors.New("invalid staking accrual transition")

var secondGrowth = [RateCount]Amount{
	{words: [3]uint64{0x41a903193b956629, 0x0000009dee092c0b, 1}},
	{words: [3]uint64{0x675c38ce027cbdc9, 0x000000e79638954d, 1}},
	{words: [3]uint64{0x8b6442ab484b03a0, 0x0000012e1bc49dc2, 1}},
	{words: [3]uint64{0x7f02e14d2544a422, 0x00000171c03a1049, 1}},
	{words: [3]uint64{0x577f8811be823258, 0x000001b2bd6e6dd9, 1}},
	{words: [3]uint64{0xb557614dc73b5312, 0x000001f146aa46cc, 1}},
	{words: [3]uint64{0x5b8e5801818121cf, 0x0000022d899d4b3f, 1}},
}

type growthPower struct {
	value Amount
	fits  bool
}

var growthPowers = func() [RateCount][64]growthPower {
	var table [RateCount][64]growthPower
	for rate, root := range secondGrowth {
		table[rate][0] = growthPower{root, true}
		for bit := 1; bit < 64; bit++ {
			prev := table[rate][bit-1]
			if !prev.fits {
				break
			}
			value, ok := prev.value.mulFloor(prev.value)
			table[rate][bit] = growthPower{value, ok}
		}
	}
	return table
}()

func RateIndex(rateBPS uint64) (int, bool) {
	if rateBPS < 1000 || rateBPS > 4000 || (rateBPS-1000)%500 != 0 {
		return 0, false
	}
	return int((rateBPS - 1000) / 500), true
}

func CompoundBalance(balance Amount, rateBPS, seconds uint64) (Amount, error) {
	i, ok := RateIndex(rateBPS)
	if !ok || balance.Compare(NanoAmount(MaxSupply)) > 0 {
		return Amount{}, ErrAccrual
	}
	value := grow(balance, i, seconds)
	if value.Compare(NanoAmount(MaxSupply)) > 0 {
		return Amount{}, ErrAccrual
	}
	return value, nil
}

func grow(balance Amount, rate int, seconds uint64) Amount {
	if balance.IsZero() || seconds == 0 {
		return balance
	}
	factor := NanoAmount(1)
	for bit, n := 0, seconds; n != 0; bit, n = bit+1, n>>1 {
		if n&1 == 0 {
			continue
		}
		power := growthPowers[rate][bit]
		if !power.fits {
			return growWide(balance, rate, seconds)
		}
		var ok bool
		factor, ok = factor.mulFloor(power.value)
		if !ok {
			return growWide(balance, rate, seconds)
		}
	}
	value, ok := balance.mulFloor(factor)
	limit := NanoAmount(MaxSupply + 1)
	if !ok || value.Compare(limit) > 0 {
		return limit
	}
	return value
}

func growWide(balance Amount, rate int, seconds uint64) Amount {
	limit := NanoAmount(MaxSupply + 1)
	factorCap := new(big.Int).Lsh(limit.big(), 128)
	mul := func(a, b *big.Int) *big.Int {
		v := new(big.Int).Rsh(new(big.Int).Mul(a, b), 128)
		if v.Cmp(factorCap) > 0 {
			return new(big.Int).Set(factorCap)
		}
		return v
	}
	factor := new(big.Int).Lsh(big.NewInt(1), 128)
	power := secondGrowth[rate].big()
	for n := seconds; n != 0; n >>= 1 {
		if n&1 != 0 {
			factor = mul(factor, power)
		}
		if n > 1 {
			power = mul(power, power)
		}
	}
	value := new(big.Int).Rsh(new(big.Int).Mul(balance.big(), factor), 128)
	if value.Cmp(limit.big()) > 0 {
		return limit
	}
	return amountFromBig(value)
}
