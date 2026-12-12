package shielded

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
)

type bridgeCircuit struct {
	InputContext, OutputContext, Binding         [2]frontend.Variable `gnark:",public"`
	Anchor, Burn, Mint                           frontend.Variable    `gnark:",public"`
	Nullifiers, Commitments                      [2]frontend.Variable `gnark:",public"`
	Authorization                                frontend.Variable    `gnark:",public"`
	Secret                                       frontend.Variable
	InputValues, InputRandomness, Indices        [2]frontend.Variable
	Paths                                        [2][TreeDepth]frontend.Variable
	OutputOwners, OutputValues, OutputRandomness [2]frontend.Variable
}

func (c *bridgeCircuit) Define(api frontend.API) error {
	h, e := mimc.NewMiMC(api)
	if e != nil {
		return e
	}
	digest := func(domain uint64, v ...frontend.Variable) frontend.Variable {
		h.Reset()
		h.Write(domain)
		h.Write(v...)
		return h.Sum()
	}
	for i := 0; i < 2; i++ {
		api.ToBinary(c.InputContext[i], 128)
		api.ToBinary(c.OutputContext[i], 128)
		api.ToBinary(c.Binding[i], 128)
	}
	api.ToBinary(c.Burn, 128)
	api.ToBinary(c.Mint, 128)
	api.AssertIsEqual(api.IsZero(c.Burn), 0)
	api.AssertIsEqual(api.IsZero(c.Mint), 0)
	api.AssertIsEqual(api.IsZero(c.Secret), 0)
	owner := digest(domainOwner, c.Secret)
	var sum frontend.Variable = 0
	var enabledCount frontend.Variable = 0
	for i := 0; i < 2; i++ {
		enabled := api.Sub(1, api.IsZero(c.Nullifiers[i]))
		enabledCount = api.Add(enabledCount, enabled)
		api.ToBinary(c.InputValues[i], 128)
		api.AssertIsEqual(api.Mul(api.Sub(1, enabled), c.InputValues[i]), 0)
		api.AssertIsEqual(api.Mul(enabled, api.IsZero(c.InputValues[i])), 0)
		api.AssertIsEqual(api.Mul(enabled, api.IsZero(c.InputRandomness[i])), 0)
		note := digest(domainNote, c.InputContext[0], c.InputContext[1], owner, c.InputValues[i], c.InputRandomness[i])
		nf := digest(domainNullifier, c.InputContext[0], c.InputContext[1], c.Secret, c.InputRandomness[i])
		api.AssertIsEqual(c.Nullifiers[i], api.Mul(enabled, nf))
		bits := api.ToBinary(c.Indices[i], TreeDepth)
		for level := 0; level < TreeDepth; level++ {
			left := api.Select(bits[level], c.Paths[i][level], note)
			right := api.Select(bits[level], note, c.Paths[i][level])
			note = digest(domainTree, level, left, right)
		}
		api.AssertIsEqual(api.Mul(enabled, api.Sub(note, c.Anchor)), 0)
		sum = api.Add(sum, c.InputValues[i])
		api.ToBinary(c.OutputValues[i], 128)
		api.AssertIsEqual(api.IsZero(c.OutputOwners[i]), 0)
		api.AssertIsEqual(api.IsZero(c.OutputRandomness[i]), 0)
		context := c.InputContext
		if i == 1 {
			context = c.OutputContext
		}
		api.AssertIsEqual(c.Commitments[i], digest(domainNote, context[0], context[1], c.OutputOwners[i], c.OutputValues[i], c.OutputRandomness[i]))
	}
	api.AssertIsEqual(api.IsZero(enabledCount), 0)
	api.AssertIsEqual(sum, api.Add(c.Burn, c.OutputValues[0]))
	api.AssertIsEqual(c.OutputValues[1], c.Mint)
	api.AssertIsEqual(c.Authorization, digest(domainAuthorization, c.InputContext[0], c.InputContext[1], c.Binding[0], c.Binding[1], c.Secret, c.OutputRandomness[0]))
	return nil
}
func bridgeAssignment(s BridgeStatement, w BridgeWitness) *bridgeCircuit {
	c := &bridgeCircuit{Anchor: s.Anchor.integer(), Burn: s.Burn.Big(), Mint: s.Mint.Big(), Authorization: s.Authorization.integer(), Secret: w.Key.secret.integer()}
	from, to, b := split(s.InputContext), split(s.OutputContext), split(s.Binding)
	for i := 0; i < 2; i++ {
		c.InputContext[i] = from[i].integer()
		c.OutputContext[i] = to[i].integer()
		c.Binding[i] = b[i].integer()
		c.Nullifiers[i] = s.Nullifiers[i].integer()
		c.Commitments[i] = s.Commitments[i].integer()
		c.InputValues[i] = w.Inputs[i].Note.Value.Big()
		c.InputRandomness[i] = w.Inputs[i].Note.Randomness.integer()
		c.Indices[i] = w.Inputs[i].Index
		for j := 0; j < TreeDepth; j++ {
			c.Paths[i][j] = w.Inputs[i].Path[j].integer()
		}
		c.OutputOwners[i] = w.Outputs[i].Owner.integer()
		c.OutputValues[i] = w.Outputs[i].Value.Big()
		c.OutputRandomness[i] = w.Outputs[i].Randomness.integer()
	}
	return c
}
