package shielded

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
)

type circuit struct {
	Context          [2]frontend.Variable `gnark:",public"`
	Binding          [2]frontend.Variable `gnark:",public"`
	Anchor           frontend.Variable    `gnark:",public"`
	ValueIn          frontend.Variable    `gnark:",public"`
	ValueOut         frontend.Variable    `gnark:",public"`
	Nullifiers       [2]frontend.Variable `gnark:",public"`
	Commitments      [2]frontend.Variable `gnark:",public"`
	Authorization    frontend.Variable    `gnark:",public"`
	Secret           frontend.Variable
	InputValues      [2]frontend.Variable
	InputRandomness  [2]frontend.Variable
	Indices          [2]frontend.Variable
	Paths            [2][TreeDepth]frontend.Variable
	OutputOwners     [2]frontend.Variable
	OutputValues     [2]frontend.Variable
	OutputRandomness [2]frontend.Variable
}

func (c *circuit) Define(api frontend.API) error {
	h, err := mimc.NewMiMC(api)
	if err != nil {
		return err
	}
	digest := func(domain uint64, values ...frontend.Variable) frontend.Variable {
		h.Reset()
		h.Write(domain)
		h.Write(values...)
		return h.Sum()
	}
	for i := range c.Context {
		api.ToBinary(c.Context[i], 128)
		api.ToBinary(c.Binding[i], 128)
	}
	api.ToBinary(c.ValueIn, 64)
	api.ToBinary(c.ValueOut, 64)
	api.AssertIsEqual(api.Mul(c.ValueIn, c.ValueOut), 0)
	owner := digest(domainOwner, c.Secret)
	var inputSum frontend.Variable = c.ValueIn
	var outputSum frontend.Variable = c.ValueOut
	var enabledCount frontend.Variable = 0
	for i := 0; i < 2; i++ {
		enabled := api.Sub(1, api.IsZero(c.Nullifiers[i]))
		enabledCount = api.Add(enabledCount, enabled)
		api.ToBinary(c.InputValues[i], 64)
		api.AssertIsEqual(api.Mul(api.Sub(1, enabled), c.InputValues[i]), 0)
		api.AssertIsEqual(api.Mul(enabled, api.IsZero(c.InputValues[i])), 0)
		api.AssertIsEqual(api.Mul(enabled, api.IsZero(c.Secret)), 0)
		api.AssertIsEqual(api.Mul(enabled, api.IsZero(c.InputRandomness[i])), 0)
		note := digest(domainNote, c.Context[0], c.Context[1], owner, c.InputValues[i], c.InputRandomness[i])
		nullifier := digest(domainNullifier, c.Context[0], c.Context[1], c.Secret, c.InputRandomness[i])
		api.AssertIsEqual(c.Nullifiers[i], api.Mul(enabled, nullifier))
		bits := api.ToBinary(c.Indices[i], TreeDepth)
		for level := 0; level < TreeDepth; level++ {
			left := api.Select(bits[level], c.Paths[i][level], note)
			right := api.Select(bits[level], note, c.Paths[i][level])
			note = digest(domainTree, level, left, right)
		}
		api.AssertIsEqual(api.Mul(enabled, api.Sub(note, c.Anchor)), 0)
		inputSum = api.Add(inputSum, c.InputValues[i])
		api.ToBinary(c.OutputValues[i], 64)
		api.AssertIsEqual(api.IsZero(c.OutputOwners[i]), 0)
		api.AssertIsEqual(api.IsZero(c.OutputRandomness[i]), 0)
		commitment := digest(domainNote, c.Context[0], c.Context[1], c.OutputOwners[i], c.OutputValues[i], c.OutputRandomness[i])
		api.AssertIsEqual(c.Commitments[i], commitment)
		outputSum = api.Add(outputSum, c.OutputValues[i])
	}
	shield := api.Sub(1, api.IsZero(c.ValueIn))
	api.AssertIsEqual(api.Mul(shield, enabledCount), 0)
	api.AssertIsEqual(api.Mul(api.Sub(1, shield), api.IsZero(enabledCount)), 0)
	api.AssertIsEqual(inputSum, outputSum)
	api.AssertIsEqual(c.Authorization, digest(domainAuthorization, c.Context[0], c.Context[1], c.Binding[0], c.Binding[1], c.Secret, c.OutputRandomness[0]))
	return nil
}

func assignment(s Statement, w Witness) *circuit {
	c := &circuit{Anchor: s.Anchor.integer(), ValueIn: s.ValueIn, ValueOut: s.ValueOut, Authorization: s.Authorization.integer(), Secret: w.Key.secret.integer()}
	context, binding := split(s.Context), split(s.Binding)
	for i := 0; i < 2; i++ {
		c.Context[i], c.Binding[i] = context[i].integer(), binding[i].integer()
		c.Nullifiers[i], c.Commitments[i] = s.Nullifiers[i].integer(), s.Commitments[i].integer()
		c.InputValues[i], c.InputRandomness[i], c.Indices[i] = w.Inputs[i].Note.Value, w.Inputs[i].Note.Randomness.integer(), w.Inputs[i].Index
		for j := 0; j < TreeDepth; j++ {
			c.Paths[i][j] = w.Inputs[i].Path[j].integer()
		}
		c.OutputOwners[i], c.OutputValues[i], c.OutputRandomness[i] = w.Outputs[i].Owner.integer(), w.Outputs[i].Value, w.Outputs[i].Randomness.integer()
	}
	return c
}
