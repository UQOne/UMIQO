package shielded

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
)

type unifiedCircuit struct {
	Coin          circuit
	SenderOwner   frontend.Variable `gnark:",public"`
	ReceiverOwner frontend.Variable `gnark:",public"`
	Amount        frontend.Variable `gnark:",public"`
}

func (u *unifiedCircuit) Define(api frontend.API) error {
	c := &u.Coin
	if err := c.Define(api); err != nil {
		return err
	}
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	h.Write(domainOwner, c.Secret)
	owner := h.Sum()
	api.AssertIsEqual(api.IsZero(c.Secret), 0)
	api.AssertIsEqual(c.ValueOut, 0)
	api.AssertIsEqual(c.OutputOwners[1], owner)
	disclosed := api.Sub(1, api.IsZero(u.Amount))
	api.AssertIsEqual(u.SenderOwner, api.Mul(disclosed, owner))
	api.AssertIsEqual(u.ReceiverOwner, api.Mul(disclosed, c.OutputOwners[0]))
	api.AssertIsEqual(u.Amount, api.Mul(disclosed, c.OutputValues[0]))
	api.AssertIsEqual(api.Mul(disclosed, c.ValueIn), 0)
	api.AssertIsEqual(api.Mul(c.ValueIn, api.Sub(c.OutputOwners[0], owner)), 0)
	api.AssertIsEqual(api.Mul(c.ValueIn, c.OutputValues[1]), 0)
	api.AssertIsEqual(api.ToBinary(c.OutputRandomness[0], 253)[252], disclosed)
	api.ToBinary(c.OutputRandomness[1], 252)
	return nil
}

func unifiedAssignment(o Operation, w Witness) *unifiedCircuit {
	u := &unifiedCircuit{Coin: *assignment(o.Statement, w), SenderOwner: 0, ReceiverOwner: 0, Amount: 0}
	if o.Disclosure != nil {
		n := o.publicNote()
		u.SenderOwner = o.Disclosure.SenderOwner.integer()
		u.ReceiverOwner = n.Owner.integer()
		u.Amount = n.Value
	}
	return u
}
