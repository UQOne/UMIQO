package staking

import "errors"

type DepositQuote struct {
	GrossNano uint64 `json:"gross_nano,string"`
	FeeNano   uint64 `json:"fee_nano,string"`
	StakeNano uint64 `json:"stake_nano,string"`
}

func (p Policy) QuoteDeposit(gross uint64) (DepositQuote, error) {
	if err := p.Validate(); err != nil {
		return DepositQuote{}, err
	}
	if p.DepositFeeBPS != DepositFeeBPS || gross == 0 || gross > MaxSupply {
		return DepositQuote{}, errors.New("deposit quote requires pinned 10% policy and valid amount")
	}
	fee := gross / 10
	if gross%10 != 0 {
		fee++
	}
	if fee >= gross {
		return DepositQuote{}, errors.New("deposit must leave a positive stake after fee")
	}
	return DepositQuote{GrossNano: gross, FeeNano: fee, StakeNano: gross - fee}, nil
}
