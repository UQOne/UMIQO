package shielded

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type BridgeProver struct{ *Prover }
type BridgeVerifier struct {
	key        groth16.VerifyingKey
	chain      [32]byte
	activation uint64
}

func SetupBridgeDevnet() (*BridgeProver, []byte, error) {
	system, e := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &bridgeCircuit{})
	if e != nil {
		return nil, nil, e
	}
	pk, vk, e := groth16.Setup(system)
	if e != nil {
		return nil, nil, e
	}
	var raw bytes.Buffer
	if _, e = vk.WriteTo(&raw); e != nil {
		return nil, nil, e
	}
	return &BridgeProver{&Prover{system: system, key: pk}}, raw.Bytes(), nil
}
func WriteBridgeCircuit(w io.Writer) (int64, error) {
	system, e := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &bridgeCircuit{})
	if e != nil {
		return 0, e
	}
	return system.WriteTo(w)
}
func LoadBridgeVerifier(raw []byte, pin, chain [32]byte, activation uint64) (*BridgeVerifier, error) {
	if activation == 0 || chain == ([32]byte{}) || pin == ([32]byte{}) || len(raw) == 0 || len(raw) > MaxVerifierKeyBytes || sha256.Sum256(raw) != pin {
		return nil, errors.New("invalid pinned bridge verifier")
	}
	key := groth16.NewVerifyingKey(ecc.BN254)
	r := bytes.NewReader(raw)
	if _, e := key.ReadFrom(r); e != nil {
		return nil, e
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing bridge verifier bytes")
	}
	return &BridgeVerifier{key, chain, activation}, nil
}
func (p *BridgeProver) Prove(o BridgeOperation, w BridgeWitness) ([]byte, error) {
	if p == nil || p.Prover == nil || p.key == nil {
		return nil, errors.New("bridge prover unavailable")
	}
	if e := o.Validate(1); e != nil {
		return nil, e
	}
	assignment, e := frontend.NewWitness(bridgeAssignment(o.Statement, w), ecc.BN254.ScalarField())
	if e != nil {
		return nil, e
	}
	proof, e := groth16.Prove(p.system, p.key, assignment)
	if e != nil {
		return nil, e
	}
	var out bytes.Buffer
	if _, e = proof.WriteTo(&out); e != nil {
		return nil, e
	}
	if out.Len() > MaxProofBytes {
		return nil, errors.New("bridge proof too large")
	}
	return out.Bytes(), nil
}
func (v *BridgeVerifier) Verify(o BridgeOperation, raw []byte, height uint64) (VerifiedOperation, error) {
	if v == nil || v.key == nil || o.Chain != v.chain || height < v.activation {
		return VerifiedOperation{}, errors.New("bridge inactive or wrong chain")
	}
	if e := o.Validate(height); e != nil {
		return VerifiedOperation{}, e
	}
	if len(raw) == 0 || len(raw) > MaxProofBytes {
		return VerifiedOperation{}, errors.New("invalid bridge proof size")
	}
	proof := groth16.NewProof(ecc.BN254)
	r := bytes.NewReader(raw)
	if _, e := proof.ReadFrom(r); e != nil {
		return VerifiedOperation{}, e
	}
	if r.Len() != 0 {
		return VerifiedOperation{}, errors.New("trailing bridge proof bytes")
	}
	public, e := frontend.NewWitness(bridgeAssignment(o.Statement, BridgeWitness{}), ecc.BN254.ScalarField(), frontend.PublicOnly())
	if e != nil {
		return VerifiedOperation{}, e
	}
	if e = groth16.Verify(proof, v.key, public); e != nil {
		return VerifiedOperation{}, e
	}
	owned := o.clone()
	return VerifiedOperation{bridge: &owned, bridgeActivation: v.activation, valid: true}, nil
}
